// R6 A2 fixture, mirroring the B1 site in
// solana-security-patterns/examples/05-account-closure/tests/secure.ts:145
// ("Should only allow closing to authority").
//
// The corpus test is log-only: three console.log calls, no assertion, no
// transaction of its own. Its silence on 1.6.0 comes entirely from an earlier
// sibling's assertion being inherited. (The R5 B1 diagnosis described this
// test as being under a `try/catch` with the `expect` in the catch; the file
// does not contain that. This fixture follows the file.)
import * as anchor from "@coral-xyz/anchor";
import { expect } from "chai";

describe("account-closure", () => {
  describe("Security Feature 3: Lamport Destination", () => {
    it("Should allow closing own account", async () => {
      const account = anchor.web3.Keypair.generate();
      await program.methods
        .initializeVault()
        .accounts({ vault: account.publicKey, authority: user.publicKey })
        .signers([user, account])
        .rpc();
      await program.methods
        .closeVault()
        .accounts({ vault: account.publicKey, authority: user.publicKey })
        .signers([user])
        .rpc();
      const closed = await program.account.vault.fetchNullable(
        account.publicKey
      );
      expect(closed).to.be.null;
    });
  });

  describe("Security Feature 4: Destination Validation", () => {
    it("Should only allow closing to authority", async () => {
      console.log("[PASS] close = authority ensures lamports go to authority");
      console.log("   Cannot specify arbitrary destination");
      console.log("   Anchor enforces this automatically");
    });
  });
});
