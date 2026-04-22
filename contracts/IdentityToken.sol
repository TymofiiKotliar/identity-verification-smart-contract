// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title IdentityToken
 * @notice Soulbound identity token — non-transferable, issuer-controlled.
 *
 * Roles (via OpenZeppelin AccessControl):
 *   DEFAULT_ADMIN_ROLE → contract deployer; can grant/revoke roles and pause.
 *   ISSUER_ROLE        → trusted organisation; can issue and revoke tokens.
 *   VERIFIER_ROLE      → partner organisation; can read token details.
 */
contract IdentityToken is AccessControl, Pausable {

    // ─── Roles ──────────────────────────────────────────────────────────────

    bytes32 public constant ISSUER_ROLE   = keccak256("ISSUER_ROLE");
    bytes32 public constant VERIFIER_ROLE = keccak256("VERIFIER_ROLE");

    // ─── Data Structures ────────────────────────────────────────────────────

    /**
     * @dev Stored entirely in contract storage (one slot per field).
     *      `metadataHash` is an IPFS CID pointing to the encrypted off-chain record.
     */
    struct Token {
        uint256 tokenId;
        address issuer;
        address holder;
        uint256 issuedAt;
        uint256 expiresAt;   // 0 = no expiry
        string  metadataHash; // IPFS CID of the encrypted personal data file
        bool    revoked;
    }

    enum VerificationStatus {
        Valid,
        Expired,
        Revoked,
        NotFound
    }

    // ─── Storage (state variables) ───────────────────────────────────────────

    uint256 private _nextTokenId;

    // tokenId  → Token struct (primary record)
    mapping(uint256 => Token) private _tokens;

    // holder address → tokenId (quick lookup by wallet)
    mapping(address => uint256) private _holderToToken;

    // holder address → whether they currently hold a valid (non-revoked) token
    mapping(address => bool) private _hasActiveToken;

    // ─── Events ──────────────────────────────────────────────────────────────

    event TokenIssued(
        uint256 indexed tokenId,
        address indexed holder,
        address indexed issuer,
        uint256 expiresAt
    );

    event TokenRevoked(
        uint256 indexed tokenId,
        address indexed holder,
        address indexed revokedBy
    );

    event MetadataUpdated(
        uint256 indexed tokenId,
        string  newMetadataHash
    );

    // ─── Constructor ─────────────────────────────────────────────────────────

    constructor() {
        // Grant all roles to deployer; deployer can delegate from here
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(ISSUER_ROLE,        msg.sender);
        _grantRole(VERIFIER_ROLE,      msg.sender);
    }

    // ─── Issuer Actions ──────────────────────────────────────────────────────

    /**
     * @notice Issue a new identity token to `holder`.
     * @param holder       Wallet address of the identity holder.
     * @param expiresAt    Unix timestamp for expiry; pass 0 for no expiry.
     * @param metadataHash IPFS CID of the holder's encrypted personal data.
     * @return tokenId     The minted token ID.
     *
     * STORAGE WRITE: _tokens, _holderToToken, _hasActiveToken, _nextTokenId
     */
    function issue(
address holder,
        uint256 expiresAt,
        string  calldata metadataHash  // calldata: read-only, cheapest for string args
    )
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
        returns (uint256 tokenId)
    {
        require(holder != address(0),       "IdentityToken: zero address");
        require(!_hasActiveToken[holder],   "IdentityToken: holder already has active token");
        require(
            expiresAt == 0 || expiresAt > block.timestamp,
            "IdentityToken: expiry must be in the future"
        );

        tokenId = _nextTokenId;
        _nextTokenId++;                    // storage write (uint256 increment)

        // Write the full struct to storage in one assignment
        _tokens[tokenId] = Token({
            tokenId:      tokenId,
            issuer:       msg.sender,
            holder:       holder,
            issuedAt:     block.timestamp,
            expiresAt:    expiresAt,
            metadataHash: metadataHash,
            revoked:      false
        });

        _holderToToken[holder]  = tokenId; // storage write
        _hasActiveToken[holder] = true;    // storage write

        emit TokenIssued(tokenId, holder, msg.sender, expiresAt);
    }

    /**
     * @notice Revoke a token by ID. Only the original issuer or admin can revoke.
     *
     * STORAGE WRITE (via storage reference):
     *   `Token storage token` gives us a direct pointer into contract storage.
     *   Writing `token.revoked = true` persists to the blockchain.
     *   This is cheaper than loading a memory copy and writing back.
     */
    function revoke(uint256 tokenId)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
    {
        Token storage token = _tokens[tokenId];  // ← storage reference, not a copy

        require(token.holder != address(0), "IdentityToken: token does not exist");
        require(!token.revoked,             "IdentityToken: already revoked");
        require(
            token.issuer == msg.sender || hasRole(DEFAULT_ADMIN_ROLE, msg.sender),
            "IdentityToken: caller is not the original issuer"
        );

        token.revoked = true;                     // direct storage write via reference
        _hasActiveToken[token.holder] = false;    // storage write

        emit TokenRevoked(tokenId, token.holder, msg.sender);
    }

    /**
     * @notice Update the IPFS metadata pointer (e.g. if the off-chain file is re-encrypted).
     *         Only the original issuer can update.
     *
     * STORAGE WRITE: updates only the `metadataHash` field via storage reference.
     */
    function updateMetadata(uint256 tokenId, string calldata newMetadataHash)
        external
        onlyRole(ISSUER_ROLE)
        whenNotPaused
    {
        Token storage token = _tokens[tokenId];  // storage reference

        require(token.holder != address(0), "IdentityToken: token does not exist");
        require(!token.revoked,             "IdentityToken: token is revoked");
        require(
            token.issuer == msg.sender || hasRole(DEFAULT_ADMIN_ROLE, msg.sender),
            "IdentityToken: caller is not the original issuer"
        );

        token.metadataHash = newMetadataHash;    // only this field is written

        emit MetadataUpdated(tokenId, newMetadataHash);
    }

    // ─── Verifier Actions ────────────────────────────────────────────────────

    /**
     * @notice Check whether a holder's token is currently valid.
     * @return status  One of: Valid, Expired, Revoked, NotFound.
     * @return tokenId The token ID (0 if NotFound).
     *
     * MEMORY READ: `Token memory token` loads a copy of the struct from storage
     * into the EVM memory area. Since we only read here, a memory copy is correct
     * and avoids accidentally mutating state.
     */
    function verify(address holder)
        external
        view
        onlyRole(VERIFIER_ROLE)
        returns (VerificationStatus status, uint256 tokenId)
    {
        if (!_hasActiveToken[holder]) {
            return (VerificationStatus.NotFound, 0);
        }

        tokenId = _holderToToken[holder];
        Token memory token = _tokens[tokenId];  // ← memory copy for read-only use

        if (token.revoked) {
            return (VerificationStatus.Revoked, tokenId);
        }
        if (token.expiresAt != 0 && block.timestamp > token.expiresAt) {
            return (VerificationStatus.Expired, tokenId);
        }

        return (VerificationStatus.Valid, tokenId);
    }

    /**
     * @notice Return full token details for a given token ID.
     *         Returns a memory copy — read-only, no state change.
     */
    function getToken(uint256 tokenId)
        external
        view
        onlyRole(VERIFIER_ROLE)
        returns (Token memory)              // return a memory copy to the caller
    {
        require(
            _tokens[tokenId].holder != address(0),
            "IdentityToken: token does not exist"
        );
        return _tokens[tokenId];           // Solidity copies storage → memory here
    }

    /**
     * @notice Convenience: look up a token by holder wallet address.
     */
    function getTokenByHolder(address holder)
        external
        view
        onlyRole(VERIFIER_ROLE)
        returns (Token memory)
    {
        require(_holderToToken[holder] != 0 || _hasActiveToken[holder],
            "IdentityToken: holder has no token");
        return _tokens[_holderToToken[holder]];
    }

    // ─── Admin Actions ───────────────────────────────────────────────────────

    /// @notice Pause all state-changing operations (emergency stop).
    function pause()   external onlyRole(DEFAULT_ADMIN_ROLE) { _pause(); }

    /// @notice Resume normal operations.
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }

    // ─── Transfer Prevention (Soulbound) ─────────────────────────────────────

    /**
     * @dev Tokens are non-transferable. Any attempt to transfer via standard
     *      ERC mechanisms reverts. There is no `transfer()` or `approve()` here
     *      by design — this contract does not implement ERC721 intentionally.
     */
}
