//! The claim backend over a LEZ wallet.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, anyhow, ensure};
use lee::{
    AccountId, Actor, error::LeeError, privacy_preserving_transaction::circuit::ProgramCatalog,
    program::Program,
};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Opening, ParticipationState, Period, PeriodState, Points,
    PublicPoints,
    actors::{nullifier_seed, period_actor, period_seed},
    decode,
    voucher::nullifier,
};
use rand::RngCore as _;
use wallet::{
    AccountIdentity, AccountMention, ExecutionFailureKind, FeeParams, WalletCore,
    WalletSequencerClient, account::AccountIdWithPrivacy,
};

use crate::ClaimBackend;

/// Claims into `participant`, a private account the wallet owns, against the program at `program`.
pub struct LezBackend<'wallet, C: WalletSequencerClient> {
    pub wallet: &'wallet mut WalletCore<C>,
    pub program: AccountId,
    pub participant: AccountId,
    /// Who pays each claim's fee. `None` lets the wallet choose among the claim's private
    /// accounts.
    pub fee_payer: Option<FeePayer>,
    /// The fee settings every claim declares (tip, gas limit, headroom, …). The wallet's own can't
    /// be read back, so the backend sets these on it for each send, with a public payer added when
    /// there is one, and leaves them set.
    pub fee_params: FeeParams,
}

/// A claim's fee payer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeePayer {
    /// An owned private account, paying inside the proof: the claim stays unlinked.
    Private(AccountId),
    /// An owned public account, which signs the claim and declares its fee: it links itself to the
    /// claim.
    Public(AccountId),
}

impl<C: WalletSequencerClient> LezBackend<'_, C> {
    /// The participant, presented under a fresh blinding factor and signing for the program. It is
    /// a `PrivateOwned` mention, so the transaction is always privacy-preserving.
    fn participant(&self) -> AccountMention {
        let mut blinding = [0; 32];
        rand::thread_rng().fill_bytes(&mut blinding);
        AccountMention {
            address_openings: [blinding].into(),
            ..AccountIdentity::PrivateOwned(self.participant)
                .select_program_actor_state(self.program)
        }
    }

    fn public_payer(&self) -> Option<AccountMention> {
        match self.fee_payer {
            Some(FeePayer::Public(payer)) => Some(AccountIdentity::Public(payer).balance()),
            Some(FeePayer::Private(_)) | None => None,
        }
    }

    /// The accounts a claim declares: the participant, the period actor and each voucher's
    /// nullifier actor, so the voucher secrets stay in the proof.
    fn claim_mentions(&self, period: Period, openings: &[Opening]) -> Vec<AccountMention> {
        let public = |seed| {
            AccountIdentity::PublicPda {
                program: self.program,
                seed,
            }
            .select_program_actor_state(self.program)
            .without_authorization()
        };
        std::iter::once(self.participant())
            .chain(std::iter::once(public(period_seed(period))))
            .chain(
                openings
                    .iter()
                    .map(|opening| public(nullifier_seed(&nullifier(&opening.secret)))),
            )
            .chain(self.public_payer())
            .collect()
    }

    /// Proves and submits `message` to the participant, waiting for it to land; `false` if the
    /// program refused it, locally or as a charged revert.
    async fn send(&mut self, mentions: Vec<AccountMention>, message: Message) -> Result<bool> {
        let programs =
            ProgramCatalog::from([(self.program, participation_methods::participation())]);
        // A public payer is set as the wallet's payer for this send; a private one is named to it.
        let private_payer = match self.fee_payer {
            Some(FeePayer::Private(payer)) => {
                self.wallet.set_fee_params(self.fee_params);
                Some(payer)
            }
            Some(FeePayer::Public(payer)) => {
                self.wallet.set_fee_params(FeeParams {
                    payer: Some(AccountIdWithPrivacy::Public(payer)),
                    ..self.fee_params
                });
                None
            }
            None => {
                self.wallet.set_fee_params(self.fee_params);
                None
            }
        };
        let sent = self
            .wallet
            .send_privacy_preserving_tx_with_pre_check(
                mentions,
                0,
                Program::serialize_message(message)?,
                &programs,
                private_payer,
                |_| Ok(()),
            )
            .await;
        self.wallet.set_fee_params(self.fee_params);
        // Proving runs the public part against the state just read, so the program refusing the
        // message fails here, before anything is sent. Any other error stops the caller: it must
        // never be taken for the program's refusal.
        let (hash, _) = match sent {
            Ok(sent) => sent,
            Err(error) if is_program_failure(&error) => return Ok(false),
            Err(error) => return Err(anyhow!("the transaction could not be built: {error}")),
        };
        self.wallet.poll_transaction(hash).await?;
        let landed = self
            .wallet
            .client_owned()
            .get_transaction_receipt(hash)
            .await?
            .is_some_and(|receipt| receipt.success);
        // Landed or reverted, the wallet follows the participant's note and the fee from the chain.
        self.wallet.sync_to_latest_block().await?;
        Ok(landed)
    }

    /// Redeems `points` of the participant's to `recipient`, a public account of this wallet, which
    /// signs to receive them.
    pub async fn redeem(&mut self, recipient: AccountId, points: u64) -> Result<()> {
        let mentions = std::iter::once(self.participant())
            .chain(std::iter::once(
                AccountIdentity::Public(recipient).select_program_actor_state(self.program),
            ))
            .chain(self.public_payer())
            .collect();
        let landed = self
            .send(mentions, Message::Redeem { recipient, points })
            .await?;
        ensure!(
            landed,
            "the program refused the redemption: check the participant has {points} points left"
        );
        Ok(())
    }
}

impl<C: WalletSequencerClient> ClaimBackend for LezBackend<'_, C> {
    async fn period_state(&mut self, period: Period) -> Result<Option<PeriodState>> {
        let account = self
            .wallet
            .get_account_view(period_actor(self.program, period))
            .await?;
        Ok(account.and_then(|account| decode(account.data.actor_state(self.program))))
    }

    async fn submit(
        &mut self,
        period: Period,
        root: MerkleNode,
        leaf_count: MerkleIndex,
        openings: &[Opening],
    ) -> Result<bool> {
        let mentions = self.claim_mentions(period, openings);
        self.send(
            mentions,
            Message::ProveClaim {
                period,
                root,
                leaf_count,
                openings: openings.to_vec(),
            },
        )
        .await
    }
}

/// Whether `error` is the program refusing the message (a voucher already claimed, the period's
/// root replaced, too few points to redeem), rather than a wallet or network failure.
const fn is_program_failure(error: &ExecutionFailureKind) -> bool {
    matches!(
        error,
        ExecutionFailureKind::SimulatedRevert(_)
            | ExecutionFailureKind::TransactionBuildError(
                LeeError::ProgramExecutionFailed(_)
                    | LeeError::ProgramExitedWithCode { .. }
                    | LeeError::InvalidProgramBehavior(_)
            )
    )
}

/// `participant`'s state, from the wallet's synced private state: its points per period and those
/// it redeemed.
pub async fn participation<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    program: AccountId,
    participant: AccountId,
) -> Result<ParticipationState> {
    let account = wallet
        .get_account(AccountIdWithPrivacy::Private(participant))
        .await
        .with_context(|| {
            anyhow!("participant {participant} is not a private account of this wallet")
        })?;
    Ok(decode(account.data.actor_state(program)).unwrap_or_default())
}

/// `participant`'s points per period, from the wallet's synced private state.
pub async fn points<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    program: AccountId,
    participant: AccountId,
) -> Result<BTreeMap<Period, Points>> {
    Ok(participation(wallet, program, participant).await?.points)
}

/// The points redeemed to the public account `recipient`.
pub async fn public_points<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    program: AccountId,
    recipient: AccountId,
) -> Result<u64> {
    let account = wallet
        .get_account_view(Actor::new(recipient, program))
        .await?;
    Ok(account
        .and_then(|account| decode::<PublicPoints>(account.data.actor_state(program)))
        .map_or(0, |state| state.points))
}
