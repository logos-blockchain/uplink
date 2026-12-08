//! The claim backend over a LEZ wallet.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, anyhow};
use lee::{AccountId, privacy_preserving_transaction::circuit::ProgramCatalog, program::Program};
use participation_core::{
    MerkleIndex, MerkleNode, Message, Opening, ParticipationState, Period, PeriodState, Points,
    actors::{nullifier_seed, period_actor, period_seed},
    decode,
    voucher::nullifier,
};
use rand::RngCore as _;
use wallet::{
    AccountIdentity, AccountMention, WalletCore, WalletSequencerClient,
    account::AccountIdWithPrivacy,
};

use crate::ClaimBackend;

/// Claims into `participant`, a private account the wallet owns, against the program at `program`.
pub struct LezBackend<'wallet, C: WalletSequencerClient> {
    pub wallet: &'wallet mut WalletCore<C>,
    pub program: AccountId,
    pub participant: AccountId,
    /// Who pays each claim's fee: a private account keeps the claim unlinked; a public one links
    /// itself to it. `None` lets the wallet choose.
    pub fee_payer: Option<AccountId>,
}

impl<C: WalletSequencerClient> LezBackend<'_, C> {
    /// The accounts a claim declares: the participant, presented under a fresh blinding factor and
    /// signing for the program; the period actor; and each voucher's nullifier actor. The
    /// participant is a `PrivateOwned` mention, so the transaction is always privacy-preserving and
    /// the voucher secrets stay in the proof.
    fn mentions(&self, period: Period, openings: &[Opening]) -> Vec<AccountMention> {
        let mut blinding = [0; 32];
        rand::thread_rng().fill_bytes(&mut blinding);
        let participant = AccountMention {
            address_openings: [blinding].into(),
            ..AccountIdentity::PrivateOwned(self.participant)
                .select_program_actor_state(self.program)
        };
        let public = |seed| {
            AccountIdentity::PublicPda {
                program: self.program,
                seed,
            }
            .select_program_actor_state(self.program)
            .without_authorization()
        };
        std::iter::once(participant)
            .chain(std::iter::once(public(period_seed(period))))
            .chain(
                openings
                    .iter()
                    .map(|opening| public(nullifier_seed(&nullifier(&opening.secret)))),
            )
            .collect()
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
        let message = Message::ProveClaim {
            period,
            root,
            leaf_count,
            openings: openings.to_vec(),
        };
        let programs =
            ProgramCatalog::from([(self.program, participation_methods::participation())]);
        let sent = self
            .wallet
            .send_privacy_preserving_tx_with_pre_check(
                self.mentions(period, openings),
                0,
                Program::serialize_message(message)?,
                &programs,
                self.fee_payer,
                |_| Ok(()),
            )
            .await;
        // Proving runs the public part against the state just read, so a voucher already claimed
        // fails here, before anything is sent.
        let Ok((hash, _)) = sent else {
            return Ok(false);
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
}

/// `participant`'s points per period, from the wallet's synced private state.
pub async fn points<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    program: AccountId,
    participant: AccountId,
) -> Result<BTreeMap<Period, Points>> {
    let account = wallet
        .get_account(AccountIdWithPrivacy::Private(participant))
        .await
        .with_context(|| {
            anyhow!("participant {participant} is not a private account of this wallet")
        })?;
    Ok(crate::points(decode::<ParticipationState>(
        account.data.actor_state(program),
    )))
}
