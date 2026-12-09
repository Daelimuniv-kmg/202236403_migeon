# Security Specification: Lost & Found Management (`lostItems`)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid` and `request.auth.token.email_verified == true`).
2. `status` MUST start as `'보관중'` on creation.
3. Once `status` transitions from `'보관중'` to `'반환 완료'`, the document reaches a terminal state and CANNOT transition back or modify other fields.
4. `createdAt` and `ownerId` are immutable after creation; `createdAt` on create and `updatedAt` on create/update MUST equal `request.time`.
5. No shadow/extra fields are allowed beyond `['name', 'category', 'foundLocation', 'status', 'ownerId', 'createdAt', 'updatedAt']`, and all string fields enforce exact `minLength`/`maxLength` bounds.

## 2. Adversarial "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Create**: `{ name: "지갑", category: "지갑/카드", foundLocation: "1층 로비", status: "보관중", ownerId: "anon" }` with `auth = null`.
2. **Identity Spoofing on Create**: Signed-in user `uid_a` attempts to create with `ownerId: "uid_b"`.
3. **Unverified Email Create**: Signed-in user with `email_verified: false` attempts to create a `LostItem`.
4. **State Shortcutting on Create**: User creates item directly with `status: "반환 완료"` instead of `"보관중"`.
5. **Shadow Field Injection**: Create payload includes an undocumented ghost field `isAdmin: true`.
6. **Oversized String Poisoning**: `name` exceeds `100` characters (`"가".repeat(101)`).
7. **Invalid Path ID Poisoning**: Document ID contains invalid characters or exceeds 128 chars (e.g. `../admin` or `"a".repeat(129)`).
8. **Client Timestamp Forgery**: `createdAt` supplied as a past/future client timestamp instead of `request.time`.
9. **Unauthorized Update (Cross-User)**: `uid_b` attempts to mark `uid_a`'s item as `'반환 완료'`.
10. **Terminal State Reversal**: User attempts to revert `'반환 완료'` back to `'보관중'`.
11. **Update Gap / Field Tampering**: During mark-returned update, user also modifies `name` or `ownerId`.
12. **Blanket List Scraping**: Unauthenticated user or `uid_b` attempts to `list` `/lostItems` without `where('ownerId', '==', uid_b)`.
