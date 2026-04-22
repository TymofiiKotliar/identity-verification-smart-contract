// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";
import "./IdentityToken.sol";

/**
 * @title IdentityRegistry
 * @notice Manages the network of organisations that interact with IdentityToken.
 *         Acts as the top-level admin: registers issuers and verifiers,
 *         and provides a single entry point for cross-org queries.
 *
 * Relationship to IdentityToken:
 *   IdentityToken  → the ledger (stores tokens, enforces rules)
 *   IdentityRegistry → the directory (who is a trusted org, what is their role)
 *
 * This contract holds a reference to a deployed IdentityToken and calls
 * its AccessControl functions to grant/revoke roles on behalf of the network.
 */
contract IdentityRegistry is Ownable {

    // ─── Data Structures ─────────────────────────────────────────────────────

    enum OrgRole { None, Issuer, Verifier, Both }

    /**
     * @dev Stored in contract storage. `name` is a string, so it occupies
     *      its own dynamic storage slot. All other fields pack into fewer slots.
     */
    struct Organisation {
        address addr;
        string  name;
        OrgRole role;
        bool    active;
        uint256 registeredAt;
    }

    // ─── Storage ─────────────────────────────────────────────────────────────

    // The deployed IdentityToken contract this registry manages
    IdentityToken public immutable identityToken;

    // org address → Organisation struct
    mapping(address => Organisation) private _orgs;

    // Ordered list of all registered org addresses (for iteration)
    address[] private _orgAddresses;

    // ─── Events ──────────────────────────────────────────────────────────────

    event OrgRegistered(address indexed orgAddr, string name, OrgRole role);
    event OrgDeactivated(address indexed orgAddr);
    event OrgRoleUpdated(address indexed orgAddr, OrgRole newRole);

    // ─── Constructor ─────────────────────────────────────────────────────────

    /**
     * @param tokenContract Address of the already-deployed IdentityToken contract.
     *
     * NOTE: The IdentityToken must grant DEFAULT_ADMIN_ROLE to this registry's
     * address after deployment so it can manage roles on the token contract.
     */
    constructor(address tokenContract) Ownable(msg.sender) {
        require(tokenContract != address(0), "Registry: zero address");
        identityToken = IdentityToken(tokenContract);
    }

    // ─── Organisation Management ─────────────────────────────────────────────

    /**
     * @notice Register a new organisation and grant it the appropriate role(s)
     *         on the IdentityToken contract.
     *
     * STORAGE WRITE: writes a full Organisation struct into _orgs mapping,
     * then pushes the address into the _orgAddresses array.
     *
     * @param orgAddr Wallet/contract address of the organisation.
     * @param name    Human-readable name (stored in contract storage as a string).
     * @param role    Issuer, Verifier, or Both.
     */
    function registerOrg(
        address orgAddr,
        string calldata name,    // calldata: cheaper than memory for external calls
        OrgRole role
    )
        external
        onlyOwner
    {
        require(orgAddr != address(0),             "Registry: zero address");
        require(role != OrgRole.None,              "Registry: role must be Issuer, Verifier, or Both");
        require(!_orgs[orgAddr].active,            "Registry: org already registered");
        require(bytes(name).length > 0,            "Registry: name cannot be empty");

        // Write struct to storage
        _orgs[orgAddr] = Organisation({
            addr:         orgAddr,
            name:         name,
            role:         role,
            active:       true,
            registeredAt: block.timestamp
        });

        _orgAddresses.push(orgAddr);  // append to storage array

        // Grant roles on IdentityToken
        _applyRoles(orgAddr, role, true);

        emit OrgRegistered(orgAddr, name, role);
    }

    /**
     * @notice Deactivate an organisation and revoke its roles.
     *
     * STORAGE WRITE via storage reference:
     *   `Organisation storage org` points directly into _orgs[orgAddr].
     *   Only `active` and `role` fields are updated — cheaper than rewriting the whole struct.
     */
    function deactivateOrg(address orgAddr) external onlyOwner {
        Organisation storage org = _orgs[orgAddr];  // storage reference

        require(org.active, "Registry: org is not active");

        _applyRoles(orgAddr, org.role, false);  // revoke roles on token contract

        org.active = false;      // targeted storage write
        org.role   = OrgRole.None;

        emit OrgDeactivated(orgAddr);
    }

    /**
     * @notice Update an organisation's role (e.g. promote Verifier to Both).
     *
     * STORAGE READ + WRITE:
     *   We first load a memory copy to read the old role cleanly,
     *   then use a storage reference to update only the `role` field.
     */
    function updateOrgRole(address orgAddr, OrgRole newRole) external onlyOwner {
        require(newRole != OrgRole.None, "Registry: cannot set role to None; use deactivateOrg");

        Organisation memory snapshot  = _orgs[orgAddr]; // memory copy for reading old state
        require(snapshot.active, "Registry: org is not active");
        require(snapshot.role != newRole, "Registry: role is already set to this value");

        // Revoke old roles, grant new ones
        _applyRoles(orgAddr, snapshot.role, false);
        _applyRoles(orgAddr, newRole,       true);

        Organisation storage org = _orgs[orgAddr];  // storage reference to write
        org.role = newRole;

        emit OrgRoleUpdated(orgAddr, newRole);
    }

    // ─── Queries ─────────────────────────────────────────────────────────────

    /**
     * @notice Return details of a registered organisation.
     *         Returns a memory copy — no state is modified.
     */
    function getOrg(address orgAddr)
        external
        view
        returns (Organisation memory)    // memory: caller gets a copy
    {
        require(_orgs[orgAddr].registeredAt != 0, "Registry: org not found");
        return _orgs[orgAddr];
    }

    /**
     * @notice Return all registered organisation addresses.
     *
     * MEMORY ARRAY: We allocate a fixed-size memory array, then iterate over
     * the storage array _orgAddresses to copy values in.
     * This pattern avoids returning a storage pointer (not allowed externally).
     */
    function getAllOrgs() external view returns (address[] memory) {
        uint256 count = _orgAddresses.length;

        // Allocate memory array of known size
        address[] memory result = new address[](count);

        for (uint256 i = 0; i < count; i++) {
            result[i] = _orgAddresses[i];  // copy from storage to memory
        }

        return result;
    }

    /**
     * @notice Return only active organisations with a given role.
     *
     * TWO-PASS PATTERN (common in Solidity when final size is unknown):
     *   Pass 1 — count matching orgs (to know how big to make the memory array).
     *   Pass 2 — fill the memory array.
     *   This avoids dynamic resizing, which is expensive in Solidity.
     */
    function getOrgsByRole(OrgRole role)
        external
        view
        returns (Organisation[] memory)
    {
        uint256 total = _orgAddresses.length;

        // Pass 1: count matches
        uint256 matchCount = 0;
        for (uint256 i = 0; i < total; i++) {
            Organisation storage org = _orgs[_orgAddresses[i]]; // storage ref for efficiency
            if (org.active && (org.role == role || org.role == OrgRole.Both)) {
                matchCount++;
            }
        }

        // Allocate exact-size memory array
        Organisation[] memory result = new Organisation[](matchCount);

        // Pass 2: fill array
        uint256 idx = 0;
        for (uint256 i = 0; i < total; i++) {
            Organisation storage org = _orgs[_orgAddresses[i]];
            if (org.active && (org.role == role || org.role == OrgRole.Both)) {
                result[idx] = org;  // storage → memory copy
                idx++;
            }
        }

        return result;
    }

    // ─── Internal Helpers ────────────────────────────────────────────────────

    /**
     * @dev Grant or revoke roles on the IdentityToken contract.
     *      `grant = true` → grantRole, `grant = false` → revokeRole.
     */
    function _applyRoles(address orgAddr, OrgRole role, bool grant) internal {
        bytes32 issuerRole   = identityToken.ISSUER_ROLE();
        bytes32 verifierRole = identityToken.VERIFIER_ROLE();

        if (role == OrgRole.Issuer || role == OrgRole.Both) {
            if (grant) identityToken.grantRole(issuerRole,   orgAddr);
            else       identityToken.revokeRole(issuerRole,  orgAddr);
        }
        if (role == OrgRole.Verifier || role == OrgRole.Both) {
            if (grant) identityToken.grantRole(verifierRole,  orgAddr);
            else       identityToken.revokeRole(verifierRole, orgAddr);
        }
    }
}
