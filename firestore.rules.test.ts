/**
 * Structural Security Rule Verification Spec for AURA AI Firestore Rules.
 * Maps adversarial payloads to explicit guards in firestore.rules.
 */

export interface AdversarialCase {
  id: number;
  name: string;
  targetPath: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  payload: Record<string, unknown>;
  expectedResult: 'PERMISSION_DENIED';
  enforcedByRule: string;
}

export const DIRTY_DOZEN_TESTS: AdversarialCase[] = [
  {
    id: 1,
    name: 'Unauthenticated profile read',
    targetPath: '/users/user_abc',
    operation: 'get',
    payload: {},
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'isSignedIn() && isOwner(uid)',
  },
  {
    id: 2,
    name: 'Cross-user profile read',
    targetPath: '/users/victim_uid',
    operation: 'get',
    payload: {},
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'request.auth.uid == uid || isAdmin()',
  },
  {
    id: 3,
    name: 'Cross-user conversation list scrape',
    targetPath: '/users/victim_uid/conversations',
    operation: 'list',
    payload: {},
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'isOwner(uid) && resource.data.uid == request.auth.uid',
  },
  {
    id: 4,
    name: 'Self-upgrade plan or freeMessagesAllowed on signup',
    targetPath: '/users/user_abc',
    operation: 'create',
    payload: { subscriptionPlan: 'pro', freeMessagesAllowed: 9999, accountStatus: 'active' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: "incoming().subscriptionPlan == 'free' && incoming().freeMessagesAllowed == 15",
  },
  {
    id: 5,
    name: 'Shadow field injection (isAdmin)',
    targetPath: '/users/user_abc',
    operation: 'create',
    payload: { isAdmin: true, uid: 'user_abc' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'data.keys().hasOnly([...])',
  },
  {
    id: 6,
    name: 'Self-upgrade plan or decrement freeMessagesUsed on update',
    targetPath: '/users/user_abc',
    operation: 'update',
    payload: { subscriptionPlan: 'pro', freeMessagesUsed: 0 },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'incoming().subscriptionPlan == existing().subscriptionPlan && incoming().freeMessagesUsed >= existing().get(\'freeMessagesUsed\', 0)',
  },
  {
    id: 7,
    name: 'Client-forged payment or subscription write',
    targetPath: '/users/user_abc/payments/pay_forged',
    operation: 'create',
    payload: { paymentId: 'pay_forged', status: 'succeeded', amount: 10 },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'allow create: if isValidId(uid) && isValidId(paymentId) && isAdmin()',
  },
  {
    id: 8,
    name: 'Client tampering with public plans catalogue',
    targetPath: '/plans/pro',
    operation: 'update',
    payload: { monthlyPrice: 0 },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'allow create, update: if isValidId(planId) && isAdmin()',
  },
  {
    id: 9,
    name: 'Unbounded attachments array on message',
    targetPath: '/users/user_abc/conversations/conv_1/messages/msg_1',
    operation: 'create',
    payload: { attachments: Array(15).fill({ name: 'f.txt' }) },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'data.attachments.size() <= 10',
  },
  {
    id: 10,
    name: 'Orphaned message write without matching parent conversation',
    targetPath: '/users/user_abc/conversations/missing_conv/messages/msg_1',
    operation: 'create',
    payload: { uid: 'user_abc', conversationId: 'missing_conv' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'get(/databases/$(database)/documents/users/$(uid)/conversations/$(conversationId)).data.uid == request.auth.uid',
  },
  {
    id: 11,
    name: 'Unverified email spoofing admin check',
    targetPath: '/admins/fake_admin',
    operation: 'create',
    payload: { uid: 'fake_admin', email: 'codewithsmile8045@gmail.com' },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'request.auth.token.email_verified == true',
  },
  {
    id: 12,
    name: 'Client modifying usage log after creation',
    targetPath: '/users/user_abc/usage/use_1',
    operation: 'update',
    payload: { messageCounted: false },
    expectedResult: 'PERMISSION_DENIED',
    enforcedByRule: 'allow update, delete: if isAdmin()',
  },
];
