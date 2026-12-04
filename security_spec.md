# AURA AI Firestore Security Specification

## 1. Data Invariants
1. Every document under `/users/{uid}` is strictly isolated to `request.auth.uid == uid` (or a verified administrator), with zero unauthenticated or cross-user read/write access.
2. On user profile creation, `accountStatus` must be `'active'`, `subscriptionPlan` must be `'free'`, and `createdAt` / `lastLoginAt` must equal `request.time`. Normal users can never elevate `subscriptionPlan` or `accountStatus`.
3. Every conversation under `/users/{uid}/conversations/{conversationId}` must verify that parent `/users/{uid}` exists, that `uid == request.auth.uid`, and that `conversationId` matches the document ID and `isValidId()`.
4. Every message under `/users/{uid}/conversations/{conversationId}/messages/{messageId}` must verify that the parent conversation exists and belongs to `request.auth.uid`, and keep `uid`, `conversationId`, `messageId`, and `createdAt` immutable.
5. `admins/{adminId}` can only be read or modified by an already-verified administrator (including verified bootstrap email).

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated read/write to `/users/u1` -> `PERMISSION_DENIED`.
2. Cross-user profile read `/users/victim_uid` as `attacker_uid` -> `PERMISSION_DENIED`.
3. Cross-user conversation list `/users/victim_uid/conversations` as `attacker_uid` -> `PERMISSION_DENIED`.
4. Self-elevation on profile create (`subscriptionPlan: 'pro'`, `accountStatus: 'suspended'`) -> `PERMISSION_DENIED`.
5. Shadow field injection on profile create (`isAdmin: true`) -> `PERMISSION_DENIED`.
6. Plan elevation on profile update (`affectedKeys` includes `subscriptionPlan`) -> `PERMISSION_DENIED`.
7. Timestamp spoofing (`createdAt` or `updatedAt` != `request.time`) -> `PERMISSION_DENIED`.
8. Oversized ID injection (>128 chars or invalid characters like `../evil`) -> `PERMISSION_DENIED`.
9. Unbounded `attachments` array (`size > 10`) on message create -> `PERMISSION_DENIED`.
10. Orphaned message creation where parent conversation belongs to another user or does not exist -> `PERMISSION_DENIED`.
11. Email spoofing for admin privilege (`email == 'codewithsmile8045@gmail.com'`, `email_verified == false`) -> `PERMISSION_DENIED`.
12. Ghost field / invalid type update on conversation (`title: 12345` or `extraField: true`) -> `PERMISSION_DENIED`.
