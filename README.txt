# Identity Verification Smart Contract

## 1. Justification
The core problem is straightforward: one organization issues identity, many others need to verify it — without calling the issuer's internal systems every time. Unlike a centralized API approach, the ledger acts as a shared source of truth — no organization needs a direct integration with the issuer, no single database can go down and break verification globally, and revocation is visible to all verifiers instantly. The simplified scope avoids the hardest problems of the full proposal: no cross-border law, no national-scale key recovery, and lower privacy sensitivity than medical or tax records — the only point of the system is to verify if the document is authentic.

## 2. Proposed Solution

### Core Idea

An issuing organization deploys a **smart contract** on a permissioned blockchain. When a member joins, the contract mints a non-transferable token to their wallet. Any other organization on the same network can query that contract to verify membership and retrieve approved personal data fields — nothing more.

### Token
Each token represents a **non-transferable identity credential** (similar to a “soulbound token”) and is designed to expose only what is necessary for verification.  
  
**Structure (on-chain metadata):**  
- `token_id` — globally unique identifier of the credential  
- `issuer_addr` — blockchain address of the issuing organization  
- `holder_addr` — blockchain address of the identity holder  
- `issued_at` — timestamp of issuance  
- `expires_at` — expiration timestamp (if applicable)  
  
**Design considerations:**  
- **Non-transferability:** enforced at the smart contract level to prevent selling or sharing identities. 
- **Minimal data exposure:** no sensitive personal data is stored directly on-chain. Instead:  
	- Optional **off-chain data references** (e.g., IPFS hash or encrypted database pointer) can be used.  
- Verifiers only receive a validity status or explicitly approved fields.  

### Workflows
**Issuing an ID**
1. Member registers with the issuing organization.
2. Organization calls `issue(wallet_address)` on the contract.
3. Token is minted to the member's wallet — non-transferable by contract enforcement.

**Verifying an ID**
1. Member presents their wallet address.
2. Verifier calls `verify(wallet_address)` on the contract.
3. Contract returns: valid / expired / revoked.

**Revoking an ID**
1. Issuer calls `revoke(token_id)` on the contract.
2. Revocation is immediately visible to all verifiers on the network.

## 3. Limitations & Trade-offs
- **Wallet loss = identity loss.** Members who lose their private key lose access.
- **Permissioned ≠ fully decentralized.** Trust is distributed across member organizations, not truly open.
- **Blockchain overhead for a small network.** If only 3–5 organizations are involved, a shared REST API with signed JWTs might be simpler. Blockchain pays off as the network grows and trust between parties decreases.
- **UX burden.** Members need wallets. For non-technical users, abstracting key management is necessary and non-trivial.

## 4. Summary
The proposed system uses a **permissioned blockchain and non-transferable identity tokens** to enable trustless verification between organizations without relying on a central authority.  
Instead of repeatedly querying an issuer’s internal database, verifiers can independently confirm identity validity through a shared ledger. Tokens act as secure, minimal representations of identity, while the network ensures consistency, availability, and immediate visibility of changes such as revocation.  
This approach is most beneficial in environments with **multiple semi-trusted organizations** that need a common verification layer but want to avoid tight integrations or single points of failure.
