import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import {
  assertModelAllowed,
  formatAiError,
  generateCompareConsensus,
  generateSlidesDeck,
  generateSlidesOutline,
  generateWebsiteBundle,
  getBudgetConfig,
  getEnabledChatModels,
  logUsage,
  routeAutoModel,
  runOpenRouterDecision,
  runOpenRouterExtraction,
  streamModelChat,
  synthesizeHeygenSpeech,
  transcribeAudioWithGemini,
  verifyOpenRouterCatalogue,
  type AttachmentInput,
  type ReasoningEffortLevel,
  type RegistryModel,
} from './server/aiGateway.ts';
import {
  matchKnowledgeEntry,
  type KnowledgeEntry,
} from './server/knowledgeBase.ts';
import { validatePluginArchiveBuffer } from './server/pluginArchive.ts';
import {
  PLUGIN_CATEGORIES,
  PLUGIN_CATALOG,
  decryptSecret,
  encryptSecret,
  executePluginTool,
  generatePkcePair,
  getCatalogPlugin,
  getOAuthConfigForProvider,
  maskSecret,
  probeMcpServer,
  renderOAuthPopupResultHtml,
  signOAuthState,
  verifyOAuthState,
  verifyProviderApiKey,
} from './server/pluginCatalog.ts';
import {
  clearSessionCookie,
  createSessionForUser,
  createUserAccount,
  getAdminClaimStatus,
  getUserFromRequest,
  hashPassword,
  requireAdmin,
  requireAuth,
  setSessionCookie,
  verifyAdminPasscode,
  verifyPassword,
  type AuthenticatedRequest,
} from './server/auth.ts';
import { buildAuraSystemInstruction } from './server/companyContext.ts';
import { db, generateId, initDatabase } from './server/db.ts';

import {
  cancelStripeSubscriptionIfLive,
  calculateServerCheckoutSummary,
  createStripeCheckoutSessionForUser,
  getStripeReadiness,
  handleStripeWebhookEvent,
  validatePromotionCode,
  type PlanRecord,
} from './server/stripeBilling.ts';

initDatabase();

const app = express();
const PORT = 3000;

// Stripe Webhook MUST receive raw Buffer BEFORE express.json() parses the body
app.post('/api/webhooks/stripe', express.raw({ type: 'application/json' }), (req: Request, res: Response) => {
  const sig = req.headers['stripe-signature'];
  const signature = Array.isArray(sig) ? sig[0] : sig;
  const result = handleStripeWebhookEvent(req.body as Buffer, signature);
  if (!result.ok) {
    res.status(result.status).json({ error: result.error });
    return;
  }
  res.json({ received: true, duplicate: result.duplicate, eventType: result.eventType });
});

app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true }));

// Simple per-IP in-memory rate limiter for AI endpoints
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function rateLimit(maxPerMinute: number) {
  return (req: Request, res: Response, next: () => void) => {
    const key = `${req.ip}:${req.path}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
      next();
      return;
    }
    if (bucket.count >= maxPerMinute) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait a moment and try again.' });
      return;
    }
    bucket.count += 1;
    next();
  };
}

function getUserUsageSummary(userId: string) {
  const user = db
    .prepare(
      `SELECT plan, subscription_status, free_messages_allowed, free_messages_used, token_allowance, tokens_used, current_period_start, current_period_end
       FROM users WHERE id = ?`
    )
    .get(userId) as
    | {
        plan: string;
        subscription_status: string;
        free_messages_allowed: number;
        free_messages_used: number;
        token_allowance: number | null;
        tokens_used: number;
        current_period_start: string | null;
        current_period_end: string | null;
      }
    | undefined;

  const planId = user?.plan || 'free';
  const plan = db.prepare('SELECT * FROM subscription_plans WHERE id = ?').get(planId) as PlanRecord | undefined;

  const logAgg = db
    .prepare(
      `SELECT COUNT(CASE WHEN message_counted = 1 THEN 1 END) as countedMessages,
              COALESCE(SUM(COALESCE(total_tokens, COALESCE(tokens_in, 0) + COALESCE(tokens_out, 0))), 0) as loggedTokens
       FROM usage_logs WHERE user_id = ?`
    )
    .get(userId) as { countedMessages: number; loggedTokens: number };

  const messagesUsed = Math.max(user?.free_messages_used ?? 0, logAgg.countedMessages ?? 0);
  const tokensUsed = Math.max(user?.tokens_used ?? 0, logAgg.loggedTokens ?? 0);

  const messageLimit =
    planId === 'free'
      ? Math.max(15, user?.free_messages_allowed ?? plan?.message_limit ?? 15)
      : plan?.message_limit ?? null;

  const messagesRemaining =
    messageLimit !== null ? Math.max(0, messageLimit - messagesUsed) : null;

  const tokenLimit = user?.token_allowance ?? plan?.token_limit ?? null;
  const tokensRemaining =
    tokenLimit !== null && tokenLimit > 0 ? Math.max(0, tokenLimit - tokensUsed) : null;

  return {
    messagesUsed,
    messageLimit,
    messagesRemaining,
    freeMessagesAllowed: user?.free_messages_allowed ?? 15,
    freeMessagesUsed: messagesUsed,
    tokensUsed,
    tokenLimit,
    tokensRemaining,
    planName: plan?.name ?? 'Free Plan',
    planId: (plan?.id ?? planId) as 'free' | 'starter' | 'basic' | 'pro' | 'premium',
    subscriptionStatus: user?.subscription_status || 'free',
    currentPeriodStart: user?.current_period_start || null,
    currentPeriodEnd: user?.current_period_end || null,
  };
}

function checkUserQuota(userId: string): { allowed: boolean; code?: string; error?: string; usage: ReturnType<typeof getUserUsageSummary> } {
  const usage = getUserUsageSummary(userId);
  if (usage.planId === 'free' && usage.messageLimit !== null && usage.messagesUsed >= usage.messageLimit) {
    return {
      allowed: false,
      code: 'FREE_LIMIT_REACHED',
      error: `You've used all ${usage.messageLimit} free messages. Choose a plan to continue using AURA AI.`,
      usage,
    };
  }
  if (usage.messageLimit !== null && usage.messageLimit > 0 && usage.messagesUsed >= usage.messageLimit) {
    return {
      allowed: false,
      code: 'MESSAGE_LIMIT_REACHED',
      error: `You have reached your ${usage.planName} message limit (${usage.messagesUsed}/${usage.messageLimit}).`,
      usage,
    };
  }
  if (usage.tokenLimit !== null && usage.tokenLimit > 0 && usage.tokensUsed >= usage.tokenLimit) {
    return {
      allowed: false,
      code: 'TOKEN_LIMIT_REACHED',
      error: `You have reached your ${usage.planName} token allowance (${usage.tokensUsed.toLocaleString()} tokens).`,
      usage,
    };
  }
  return { allowed: true, usage };
}

// ---------- Health ----------
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, product: 'AURA AI', budget: getBudgetConfig() });
});

// ---------- Auth & Session ----------
app.get('/api/auth/me', async (req, res) => {
  const { user } = await getUserFromRequest(req);

  if (!user) {
    res.json({ user: null, settings: null, usage: null, budget: getBudgetConfig() });
    return;
  }

  const settings = db.prepare('SELECT * FROM user_settings WHERE user_id = ?').get(user.id);
  const usage = getUserUsageSummary(user.id);
  res.json({
    user,
    settings,
    usage,
    budget: getBudgetConfig(),
  });
});

app.post('/api/auth/signup', (req, res) => {
  const { name, email, password, referralCode } = req.body as {
    name?: string;
    email?: string;
    password?: string;
    referralCode?: string;
  };
  if (!name || !email || !password || password.length < 6) {
    res.status(400).json({ error: 'Name, valid email, and password (min 6 characters) are required.' });
    return;
  }
  const normalizedEmail = email.trim().toLowerCase();
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
  if (exists) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }
  const user = createUserAccount({ name, email: normalizedEmail, password, referralCodeUsed: referralCode });
  const token = createSessionForUser(user.id, req);
  setSessionCookie(res, token);
  res.status(201).json({
    user,
    token,
    settings: db.prepare('SELECT * FROM user_settings WHERE user_id = ?').get(user.id),
    usage: getUserUsageSummary(user.id),
  });
});

app.post('/api/auth/signin', (req, res) => {
  const { email, password } = req.body as { email?: string; password?: string };
  if (!email || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }
  const row = db
    .prepare('SELECT * FROM users WHERE email = ?')
    .get(email.trim().toLowerCase()) as (AuthenticatedRequest['user'] & { password_hash: string | null }) | undefined;

  if (!row || !verifyPassword(password, row.password_hash)) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }
  if (row.status !== 'active') {
    res.status(403).json({ error: 'Account is suspended.' });
    return;
  }

  const token = createSessionForUser(row.id, req);
  setSessionCookie(res, token);
  const { password_hash: _ph, ...user } = row;
  res.json({
    user,
    token,
    settings: db.prepare('SELECT * FROM user_settings WHERE user_id = ?').get(user.id),
    usage: getUserUsageSummary(user.id),
  });
});

app.post('/api/auth/logout', async (req: AuthenticatedRequest, res) => {
  const { tokenHash } = await getUserFromRequest(req);
  if (tokenHash) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }
  clearSessionCookie(res, false);
  res.json({ ok: true });
});

app.post('/api/auth/change-password', requireAuth, (req: AuthenticatedRequest, res) => {
  const { currentPassword, newPassword } = req.body as { currentPassword?: string; newPassword?: string };
  if (!newPassword || newPassword.length < 6) {
    res.status(400).json({ error: 'New password must be at least 6 characters.' });
    return;
  }
  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user!.id) as
    | { password_hash: string | null }
    | undefined;
  if (row?.password_hash && !verifyPassword(currentPassword || '', row.password_hash)) {
    res.status(403).json({ error: 'Current password is incorrect.' });
    return;
  }
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), req.user!.id);
  res.json({ ok: true });
});

app.get('/api/auth/sessions', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare(
      `SELECT token_hash, device_info, ip, created_at, expires_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC`
    )
    .all(req.user!.id) as Array<{ token_hash: string; device_info: string; ip: string; created_at: string; expires_at: string }>;
  res.json(
    rows.map((r) => ({
      id: r.token_hash.slice(0, 12),
      deviceInfo: r.device_info,
      ip: r.ip || 'Current network',
      createdAt: r.created_at,
      current: r.token_hash === req.sessionTokenHash,
    }))
  );
});

app.post('/api/auth/logout-others', requireAuth, (req: AuthenticatedRequest, res) => {
  if (req.sessionTokenHash) {
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(req.user!.id, req.sessionTokenHash);
  }
  res.json({ ok: true });
});

// ---------- Settings, Profile, Memory, Account Data ----------
app.get('/api/settings', requireAuth, (req: AuthenticatedRequest, res) => {
  const settings = db.prepare('SELECT * FROM user_settings WHERE user_id = ?').get(req.user!.id);
  res.json(settings);
});

app.patch('/api/settings', requireAuth, (req: AuthenticatedRequest, res) => {
  const allowed = [
    'language',
    'appearance',
    'accent_color',
    'font_family',
    'read_aloud_voice',
    'compact_sidebar',
    'show_model_labels',
    'reduce_animation',
    'default_landing_page',
    'default_chat_model',
    'enter_to_send',
    'auto_save',
    'memory_enabled',
    'notifications_json',
    'ai_preferences_json',
  ];
  const updates: string[] = [];
  const values: unknown[] = [];

  for (const key of allowed) {
    if (req.body[key] !== undefined) {
      updates.push(`${key} = ?`);
      const val =
        typeof req.body[key] === 'boolean'
          ? req.body[key]
            ? 1
            : 0
          : typeof req.body[key] === 'object'
          ? JSON.stringify(req.body[key])
          : req.body[key];
      values.push(val);
    }
  }

  if (updates.length > 0) {
    values.push(req.user!.id);
    db.prepare(`UPDATE user_settings SET ${updates.join(', ')} WHERE user_id = ?`).run(...values);
  }

  const updated = db.prepare('SELECT * FROM user_settings WHERE user_id = ?').get(req.user!.id);
  res.json(updated);
});

app.patch('/api/profile', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, phone_code, phone, country, avatar_url } = req.body as Record<string, string>;
  db.prepare(
    `UPDATE users SET
      name = COALESCE(?, name),
      phone_code = COALESCE(?, phone_code),
      phone = COALESCE(?, phone),
      country = COALESCE(?, country),
      avatar_url = COALESCE(?, avatar_url)
     WHERE id = ?`
  ).run(name?.trim() || null, phone_code || null, phone ?? null, country || null, avatar_url ?? null, req.user!.id);

  const user = db
    .prepare(
      `SELECT id, name, email, role, status, phone_code, phone, country, avatar_url, plan, referral_code, created_at
       FROM users WHERE id = ?`
    )
    .get(req.user!.id);
  res.json({ user });
});

app.get('/api/export-account', requireAuth, (req: AuthenticatedRequest, res) => {
  const uid = req.user!.id;
  res.json({
    exportedAt: new Date().toISOString(),
    user: req.user,
    settings: db.prepare('SELECT * FROM user_settings WHERE user_id = ?').get(uid),
    memories: db.prepare('SELECT * FROM user_memory WHERE user_id = ?').all(uid),
    conversations: db.prepare('SELECT * FROM conversations WHERE user_id = ?').all(uid),
    projects: db.prepare('SELECT * FROM projects WHERE user_id = ?').all(uid),
    library: db.prepare('SELECT * FROM library_items WHERE user_id = ?').all(uid),
    customExperts: db.prepare('SELECT * FROM custom_experts WHERE user_id = ?').all(uid),
    usageLogs: db.prepare('SELECT * FROM usage_logs WHERE user_id = ?').all(uid),
  });
});

app.delete('/api/account', requireAuth, (req: AuthenticatedRequest, res) => {
  if (req.user!.id === 'usr_vishal_preview') {
    res.status(400).json({ error: 'The preview workspace account cannot be deleted. Sign up with a personal account to test full deletion.' });
    return;
  }
  db.prepare('DELETE FROM users WHERE id = ?').run(req.user!.id);
  clearSessionCookie(res, true);
  res.json({ ok: true });
});

// ---------- Memory ----------
app.get('/api/memory', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM user_memory WHERE user_id = ? ORDER BY updated_at DESC')
    .all(req.user!.id);
  res.json(rows);
});

app.post('/api/memory', requireAuth, (req: AuthenticatedRequest, res) => {
  const { content, category } = req.body as { content?: string; category?: string };
  if (!content || !content.trim()) {
    res.status(400).json({ error: 'Memory content is required.' });
    return;
  }
  const id = generateId('mem');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO user_memory (id, user_id, content, category, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`
  ).run(id, req.user!.id, content.trim(), category || 'Preference', now, now);
  res.status(201).json(db.prepare('SELECT * FROM user_memory WHERE id = ?').get(id));
});

app.delete('/api/memory/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM user_memory WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  res.json({ ok: true });
});

// ---------- Models & OpenRouter Verification ----------
app.get('/api/models', (req, res) => {
  const providers = db.prepare('SELECT * FROM providers ORDER BY priority ASC').all();
  const models = db.prepare('SELECT * FROM models ORDER BY priority ASC').all() as RegistryModel[];
  const budget = getBudgetConfig();
  res.json({
    budget,
    providers,
    models: models.map((m) => ({
      ...m,
      capabilities: JSON.parse(m.capabilities_json || '[]'),
      categories: JSON.parse(m.categories_json || '[]'),
      enabled: m.enabled === 1,
      premium: m.premium === 1,
    })),
  });
});

app.post('/api/models/verify-openrouter', requireAuth, async (_req: AuthenticatedRequest, res) => {
  try {
    const result = await verifyOpenRouterCatalogue();
    res.json(result);
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'OpenRouter verification failed.' });
  }
});

app.get('/api/models/openrouter-catalogue', requireAuth, async (_req: AuthenticatedRequest, res) => {
  const budget = getBudgetConfig();
  const localModels = db.prepare('SELECT * FROM models ORDER BY priority ASC').all() as RegistryModel[];
  res.json({
    hasOpenRouterKey: budget.hasOpenRouterKey,
    hasGeminiKey: budget.hasGeminiKey,
    categorized: {
      chat: localModels.filter((m) => m.api_type === 'chat').map((m) => ({
        id: m.id,
        model_id: m.model_id,
        display_name: m.display_name,
        provider: m.provider,
        gateway: m.gateway,
        enabled: m.enabled === 1,
        cost_class: m.cost_class,
      })),
      decisions: localModels.filter((m) => m.api_type === 'decisions').map((m) => ({
        id: m.id,
        model_id: m.model_id,
        display_name: m.display_name,
        provider: m.provider,
        gateway: m.gateway,
        enabled: m.enabled === 1,
        cost_class: m.cost_class,
      })),
      tts: localModels.filter((m) => m.api_type === 'tts').map((m) => ({
        id: m.id,
        model_id: m.model_id,
        display_name: m.display_name,
        provider: m.provider,
        gateway: m.gateway,
        enabled: m.enabled === 1,
        cost_class: m.cost_class,
      })),
      media: localModels.filter((m) => m.api_type === 'image' || m.api_type === 'video').map((m) => ({
        id: m.id,
        model_id: m.model_id,
        display_name: m.display_name,
        provider: m.provider,
        api_type: m.api_type,
        enabled: m.enabled === 1,
        cost_class: m.cost_class,
      })),
    },
  });
});

app.post('/api/ai/decide', requireAuth, rateLimit(25), async (req: AuthenticatedRequest, res) => {
  const { state, questions, assets } = req.body as {
    state?: string | Record<string, unknown> | Array<unknown>;
    questions?: Record<string, unknown>;
    assets?: Record<string, { url: string; detail?: 'auto' | 'low' | 'high' }>;
  };

  if (state === undefined || state === null || !questions || typeof questions !== 'object' || Object.keys(questions).length === 0) {
    res.status(400).json({ error: 'Both "state" and non-empty "questions" map are required for Perplexity Decider.' });
    return;
  }

  try {
    const out = await runOpenRouterDecision({
      userId: req.user!.id,
      state,
      questions: questions as Parameters<typeof runOpenRouterDecision>[0]['questions'],
      assets,
    });
    res.json(out);
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Perplexity Decider request failed.') });
  }
});

app.post('/api/ai/extract', requireAuth, rateLimit(25), async (req: AuthenticatedRequest, res) => {
  const { state, fields, assets, model } = req.body as {
    state?: string | Record<string, unknown> | Array<unknown>;
    fields?: Record<string, { type: string; instructions?: string | null }>;
    assets?: Record<string, { url: string; detail?: 'auto' | 'low' | 'high' }>;
    model?: string;
  };

  if (state === undefined || state === null || !fields || typeof fields !== 'object' || Object.keys(fields).length === 0) {
    res.status(400).json({ error: 'Both "state" and non-empty "fields" map are required for Perplexity Extractions.' });
    return;
  }

  try {
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const out = await runOpenRouterExtraction({
      userId: req.user!.id,
      state,
      fields,
      assets,
      model,
      siteUrl: originHeader,
      siteName: 'AURA AI',
    });
    res.json(out);
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Perplexity Extractions request failed.') });
  }
});

// ---------- Usage, Referrals, Subscription ----------
app.get('/api/usage', requireAuth, (req: AuthenticatedRequest, res) => {
  const range = String(req.query.range || 'monthly');
  let since = new Date();
  if (range === 'daily') since.setDate(since.getDate() - 1);
  else if (range === 'weekly') since.setDate(since.getDate() - 7);
  else if (range === '3month') since.setMonth(since.getMonth() - 3);
  else since.setMonth(since.getMonth() - 1);

  const sinceIso = req.query.from ? String(req.query.from) : since.toISOString();
  const toIso = req.query.to ? String(req.query.to) : new Date().toISOString();

  const summary = getUserUsageSummary(req.user!.id);
  const byModel = db
    .prepare(
      `SELECT model_id, provider, COUNT(*) as requests,
              COALESCE(SUM(COALESCE(tokens_in, 0)), 0) as tokens_in,
              COALESCE(SUM(COALESCE(tokens_out, 0)), 0) as tokens_out,
              COALESCE(SUM(COALESCE(total_tokens, COALESCE(tokens_in, 0) + COALESCE(tokens_out, 0))), 0) as total_tokens,
              COALESCE(SUM(reported_cost), 0) as total_cost
       FROM usage_logs
       WHERE user_id = ? AND created_at >= ? AND created_at <= ?
       GROUP BY model_id, provider
       ORDER BY total_tokens DESC`
    )
    .all(req.user!.id, sinceIso, toIso);

  const history = db
    .prepare(
      `SELECT id, request_id, model_id, provider, gateway, tokens_in, tokens_out, total_tokens, usage_reported, message_counted, reported_cost, status, created_at
       FROM usage_logs
       WHERE user_id = ? AND created_at >= ? AND created_at <= ?
       ORDER BY created_at DESC LIMIT 80`
    )
    .all(req.user!.id, sinceIso, toIso);

  res.json({ summary, byModel, history, range });
});

// Monotonic sync from Firestore so cross-device usage counters can sync upwards safely
app.post('/api/usage/reconcile', requireAuth, (req: AuthenticatedRequest, res) => {
  const { freeMessagesUsed, tokensUsed } = req.body as { freeMessagesUsed?: number; tokensUsed?: number };
  const current = getUserUsageSummary(req.user!.id);
  const nextMsgs =
    typeof freeMessagesUsed === 'number' && Number.isFinite(freeMessagesUsed) && freeMessagesUsed > current.messagesUsed
      ? Math.min(Math.floor(freeMessagesUsed), 1_000_000)
      : current.messagesUsed;
  const nextTokens =
    typeof tokensUsed === 'number' && Number.isFinite(tokensUsed) && tokensUsed > current.tokensUsed
      ? Math.min(Math.floor(tokensUsed), 1_000_000_000)
      : current.tokensUsed;

  if (nextMsgs > current.messagesUsed || nextTokens > current.tokensUsed) {
    db.prepare(`UPDATE users SET free_messages_used = ?, tokens_used = ? WHERE id = ?`).run(
      nextMsgs,
      nextTokens,
      req.user!.id
    );
  }
  res.json({ usage: getUserUsageSummary(req.user!.id) });
});

app.get('/api/referrals', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM referrals WHERE referrer_user_id = ? ORDER BY created_at DESC')
    .all(req.user!.id);
  const verifiedCount = rows.filter((r: unknown) => (r as { status: string }).status === 'verified').length;
  res.json({
    referralCode: req.user!.referral_code,
    verifiedCount,
    referrals: rows,
  });
});

app.get('/api/subscription/plans', (_req, res) => {
  const plans = db
    .prepare('SELECT * FROM subscription_plans WHERE active = 1 ORDER BY sort_order ASC, name ASC')
    .all() as PlanRecord[];
  res.json(
    plans.map((p) => ({
      ...p,
      active: p.active === 1,
      admin_configured: p.admin_configured === 1,
      model_entitlements: JSON.parse(p.model_entitlements_json || '[]'),
      features: JSON.parse(p.features_json || '[]'),
    }))
  );
});

app.get('/api/checkout/summary', (req, res) => {
  const planId = String(req.query.planId || 'pro');
  const billing = req.query.billing === 'yearly' ? 'yearly' : 'monthly';
  const currency = String(req.query.currency || 'USD').toUpperCase();
  const promoCode = req.query.promoCode ? String(req.query.promoCode) : undefined;

  const summary = calculateServerCheckoutSummary({
    planId,
    billingInterval: billing,
    currency,
    promoCode,
  });

  if (!summary.ok) {
    res.status(summary.status).json({ error: summary.error, stripeReadiness: getStripeReadiness() });
    return;
  }

  res.json({
    plan: {
      id: summary.plan.id,
      name: summary.plan.name,
      description: summary.plan.description,
      features: JSON.parse(summary.plan.features_json || '[]'),
      model_entitlements: JSON.parse(summary.plan.model_entitlements_json || '[]'),
    },
    currency: summary.currency,
    billingInterval: summary.billingInterval,
    priceConfigured: summary.priceConfigured,
    subtotal: summary.subtotal,
    discount: summary.discount,
    totalDue: summary.totalDue,
    promo: summary.promo,
    stripeReadiness: summary.readiness,
  });
});

app.post('/api/promotions/validate', requireAuth, (req: AuthenticatedRequest, res) => {
  const { code, planId = 'pro', billing = 'monthly', currency = 'USD' } = req.body as {
    code?: string;
    planId?: string;
    billing?: 'monthly' | 'yearly';
    currency?: string;
  };
  const plan = db.prepare('SELECT * FROM subscription_plans WHERE id = ?').get(planId) as PlanRecord | undefined;
  const subtotal = plan
    ? plan.billing_interval === '2_months'
      ? plan.monthly_price ?? plan.yearly_price
      : plan.billing_interval === 'yearly' && plan.monthly_price === null
      ? plan.yearly_price
      : plan.billing_interval === 'monthly' && plan.yearly_price === null
      ? plan.monthly_price
      : billing === 'yearly'
      ? plan.yearly_price
      : plan.monthly_price
    : null;
  const result = validatePromotionCode({
    code,
    planId,
    subtotal,
    currency: currency.toUpperCase(),
  });
  if (!result.valid) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

app.post('/api/subscription/checkout', requireAuth, async (req: AuthenticatedRequest, res) => {
  const { planId, billing = 'monthly', currency = 'USD', promoCode, acceptedTerms } = req.body as {
    planId?: string;
    billing?: 'monthly' | 'yearly';
    currency?: string;
    promoCode?: string;
    acceptedTerms?: boolean;
  };
  if (!planId || planId === 'free') {
    res.status(400).json({ error: 'Select a valid paid subscription plan.' });
    return;
  }
  if (!acceptedTerms) {
    res.status(400).json({ error: 'Please review and accept the subscription billing terms before continuing.' });
    return;
  }

  const originUrl =
    process.env.APP_URL ||
    `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000'}`;

  try {
    const out = await createStripeCheckoutSessionForUser({
      userId: req.user!.id,
      userEmail: req.user!.email,
      planId,
      billingInterval: billing === 'yearly' ? 'yearly' : 'monthly',
      currency: currency.toUpperCase(),
      promoCode,
      originUrl,
    });
    if (!out.ok) {
      res.status(out.status).json({ configured: out.configured, eligible: out.eligible, error: out.error });
      return;
    }
    res.json({ sessionId: out.sessionId, url: out.url });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Unable to start checkout session.' });
  }
});

app.get('/api/subscription/overview', requireAuth, (req: AuthenticatedRequest, res) => {
  const usage = getUserUsageSummary(req.user!.id);
  const subscription = db
    .prepare('SELECT * FROM subscriptions WHERE user_id = ? ORDER BY updated_at DESC LIMIT 1')
    .get(req.user!.id);
  const payments = db
    .prepare('SELECT * FROM payments WHERE user_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(req.user!.id);
  const plans = db
    .prepare('SELECT * FROM subscription_plans WHERE active = 1 ORDER BY sort_order ASC')
    .all() as PlanRecord[];

  res.json({
    usage,
    subscription: subscription || null,
    payments,
    stripeReadiness: getStripeReadiness(),
    plans: plans.map((p) => ({
      ...p,
      active: p.active === 1,
      admin_configured: p.admin_configured === 1,
      model_entitlements: JSON.parse(p.model_entitlements_json || '[]'),
      features: JSON.parse(p.features_json || '[]'),
    })),
  });
});

app.post('/api/subscription/cancel', requireAuth, async (req: AuthenticatedRequest, res) => {
  const sub = db
    .prepare(`SELECT * FROM subscriptions WHERE user_id = ? AND status = 'active' ORDER BY updated_at DESC LIMIT 1`)
    .get(req.user!.id) as { id: string; provider_subscription_id: string; renewal_date: string | null } | undefined;

  if (!sub) {
    res.status(400).json({ error: 'No active paid subscription found for this account.' });
    return;
  }

  try {
    if (sub.provider_subscription_id) {
      await cancelStripeSubscriptionIfLive(sub.provider_subscription_id);
    }
    const now = new Date().toISOString();
    db.prepare(`UPDATE subscriptions SET cancel_at_period_end = 1, updated_at = ? WHERE id = ?`).run(now, sub.id);
    res.json({
      ok: true,
      effectiveAt: sub.renewal_date || 'End of current billing period',
      message: 'Your subscription will remain active until the end of the current billing cycle and will not renew.',
    });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Unable to schedule cancellation.' });
  }
});

// ---------- Conversations & Streaming Chat ----------
app.get('/api/conversations', requireAuth, (req: AuthenticatedRequest, res) => {
  const projectId = req.query.projectId ? String(req.query.projectId) : null;
  const rows = projectId
    ? db
        .prepare('SELECT * FROM conversations WHERE user_id = ? AND project_id = ? ORDER BY pinned DESC, updated_at DESC')
        .all(req.user!.id, projectId)
    : db
        .prepare('SELECT * FROM conversations WHERE user_id = ? ORDER BY pinned DESC, updated_at DESC')
        .all(req.user!.id);
  res.json(rows);
});

app.get('/api/conversations/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const conv = db
    .prepare('SELECT * FROM conversations WHERE id = ? AND user_id = ?')
    .get(req.params.id, req.user!.id);
  if (!conv) {
    res.status(404).json({ error: 'Conversation not found.' });
    return;
  }
  const messages = db
    .prepare('SELECT * FROM messages WHERE conversation_id = ? ORDER BY created_at ASC')
    .all(req.params.id) as Array<{ attachments_json: string } & Record<string, unknown>>;
  res.json({
    conversation: conv,
    messages: messages.map((m) => ({
      ...m,
      attachments: JSON.parse(m.attachments_json || '[]'),
    })),
  });
});

app.patch('/api/conversations/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const { title, pinned } = req.body as { title?: string; pinned?: boolean };
  const conv = db
    .prepare('SELECT * FROM conversations WHERE id = ? AND user_id = ?')
    .get(req.params.id, req.user!.id);
  if (!conv) {
    res.status(404).json({ error: 'Conversation not found.' });
    return;
  }
  if (title !== undefined) {
    db.prepare('UPDATE conversations SET title = ?, updated_at = ? WHERE id = ?').run(
      title.trim() || 'Untitled chat',
      new Date().toISOString(),
      req.params.id
    );
  }
  if (pinned !== undefined) {
    db.prepare('UPDATE conversations SET pinned = ? WHERE id = ?').run(pinned ? 1 : 0, req.params.id);
  }
  res.json(db.prepare('SELECT * FROM conversations WHERE id = ?').get(req.params.id));
});

app.delete('/api/conversations/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM conversations WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  res.json({ ok: true });
});

app.delete('/api/conversations', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM conversations WHERE user_id = ?').run(req.user!.id);
  res.json({ ok: true });
});

app.post('/api/chat/stream', requireAuth, rateLimit(60), async (req: AuthenticatedRequest, res) => {
  const {
    conversationId,
    message,
    modelSelection,
    projectId,
    expertId,
    expertInstructions,
    attachments = [],
    history = [],
    regenerateFromMessageId,
    editMessageId,
    requestId,
    reasoningEffort = 'none',
    webSearch = false,
    deepResearch = false,
    skipQuotaCount = false,
  } = req.body as {
    conversationId?: string;
    message?: string;
    modelSelection?: string;
    projectId?: string;
    expertId?: string;
    expertInstructions?: string;
    attachments?: AttachmentInput[];
    history?: Array<{ role: 'user' | 'assistant'; content: string }>;
    regenerateFromMessageId?: string;
    editMessageId?: string;
    requestId?: string;
    reasoningEffort?: ReasoningEffortLevel;
    webSearch?: boolean;
    deepResearch?: boolean;
    skipQuotaCount?: boolean;
  };

  if (!message || !message.trim()) {
    res.status(400).json({ error: 'Message text is required.' });
    return;
  }

  const cleanRequestId =
    requestId && /^[a-zA-Z0-9_\-]{6,128}$/.test(requestId) ? requestId : undefined;
  const isRetryOfAccepted = cleanRequestId
    ? Boolean(
        db
          .prepare(`SELECT id FROM usage_logs WHERE user_id = ? AND request_id = ? AND status = 'success'`)
          .get(req.user!.id, cleanRequestId)
      )
    : false;

  if (!isRetryOfAccepted && !regenerateFromMessageId && !skipQuotaCount) {
    const quota = checkUserQuota(req.user!.id);
    if (!quota.allowed) {
      res.status(402).json({
        code: quota.code,
        error: quota.error,
        usage: quota.usage,
      });
      return;
    }
  }

  let convId = conversationId;
  const now = new Date().toISOString();

  if (convId) {
    if (!/^[a-zA-Z0-9_\-]{1,128}$/.test(convId)) {
      res.status(400).json({ error: 'Invalid conversation identifier.' });
      return;
    }
    const existing = db
      .prepare('SELECT id, user_id FROM conversations WHERE id = ?')
      .get(convId) as { id: string; user_id: string } | undefined;
    if (existing && existing.user_id !== req.user!.id) {
      res.status(403).json({ error: 'Access denied to this conversation.' });
      return;
    }
    if (!existing) {
      const title = message.trim().slice(0, 56) + (message.trim().length > 56 ? '...' : '');
      db.prepare(
        `INSERT INTO conversations (id, user_id, project_id, expert_id, title, model_id, pinned, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
      ).run(convId, req.user!.id, projectId || null, expertId || null, title, modelSelection || 'auto', now, now);
    }
  } else {
    convId = generateId('conv');
    const title = message.trim().slice(0, 56) + (message.trim().length > 56 ? '...' : '');
    db.prepare(
      `INSERT INTO conversations (id, user_id, project_id, expert_id, title, model_id, pinned, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
    ).run(convId, req.user!.id, projectId || null, expertId || null, title, modelSelection || 'auto', now, now);
  }

  // Handle edit or regenerate
  if (editMessageId) {
    const targetMsg = db
      .prepare('SELECT created_at FROM messages WHERE id = ? AND conversation_id = ?')
      .get(editMessageId, convId) as { created_at: string } | undefined;
    if (targetMsg) {
      db.prepare('DELETE FROM messages WHERE conversation_id = ? AND created_at >= ?').run(convId, targetMsg.created_at);
    }
  } else if (regenerateFromMessageId) {
    const targetMsg = db
      .prepare('SELECT created_at FROM messages WHERE id = ? AND conversation_id = ?')
      .get(regenerateFromMessageId, convId) as { created_at: string } | undefined;
    if (targetMsg) {
      db.prepare('DELETE FROM messages WHERE conversation_id = ? AND created_at >= ?').run(convId, targetMsg.created_at);
    }
  }

  if (!regenerateFromMessageId && !skipQuotaCount) {
    const userMsgId = generateId('msg');
    const safeAttachments = attachments.map((a) => ({
      name: a.name,
      mimeType: a.mimeType,
      hasData: Boolean(a.dataBase64 || a.textContent),
    }));
    db.prepare(
      `INSERT INTO messages (id, conversation_id, role, content, attachments_json, created_at)
       VALUES (?, ?, 'user', ?, ?, ?)`
    ).run(userMsgId, convId, message.trim(), JSON.stringify(safeAttachments), now);
  }

  // Resolve model (Auto Mode vs explicit)
  let selectedModel: RegistryModel | undefined;
  let routingMeta: { auto: boolean; taskCategory?: string; reason?: string } = { auto: false };

  try {
    if (!modelSelection || modelSelection === 'auto') {
      const routed = await routeAutoModel({
        userId: req.user!.id,
        prompt: message,
        hasImages: attachments.some((a) => a.mimeType.startsWith('image/')),
        hasDocs: attachments.some((a) => !a.mimeType.startsWith('image/')),
      });
      selectedModel = routed.model;
      routingMeta = { auto: true, taskCategory: routed.taskCategory, reason: routed.routingReason };
    } else {
      selectedModel = db
        .prepare('SELECT * FROM models WHERE id = ? OR model_id = ?')
        .get(modelSelection, modelSelection) as RegistryModel | undefined;
      if (!selectedModel) {
        res.status(404).json({ error: 'Selected model not found in server registry.' });
        return;
      }
      await assertModelAllowed(selectedModel);
    }
  } catch (err) {
    res.status(403).json({ error: err instanceof Error ? err.message : 'Model unavailable.' });
    return;
  }

  // Load published Knowledge Q&A entries (SQLite + optional synced client entries)
  const { knowledgeEntries: clientKbEntries = [], executePluginConfirm } = req.body as {
    knowledgeEntries?: KnowledgeEntry[];
    executePluginConfirm?: { pluginId: string; toolName: string; args?: Record<string, unknown> };
  };

  const sqliteKbRows = db
    .prepare('SELECT * FROM aura_knowledge ORDER BY updated_at DESC')
    .all() as Array<{
      id: string;
      question: string;
      aliases_json: string;
      keywords_json: string;
      category: string;
      answer: string;
      published: number;
      updated_at: string;
      updated_by: string;
    }>;

  const kbMap = new Map<string, KnowledgeEntry>();
  for (const row of sqliteKbRows) {
    kbMap.set(row.id, {
      id: row.id,
      question: row.question,
      aliases: JSON.parse(row.aliases_json || '[]'),
      keywords: JSON.parse(row.keywords_json || '[]'),
      category: row.category || 'General',
      answer: row.answer,
      published: row.published === 1,
      updatedAt: row.updated_at,
      updatedBy: row.updated_by,
    });
  }
  if (Array.isArray(clientKbEntries)) {
    for (const item of clientKbEntries) {
      if (item && typeof item.id === 'string' && typeof item.question === 'string' && typeof item.answer === 'string') {
        kbMap.set(item.id, {
          id: item.id,
          question: item.question,
          aliases: Array.isArray(item.aliases) ? item.aliases : [],
          keywords: Array.isArray(item.keywords) ? item.keywords : [],
          category: item.category || 'General',
          answer: item.answer,
          published: Boolean(item.published),
          updatedAt: item.updatedAt || now,
          updatedBy: item.updatedBy || 'Admin',
        });
      }
    }
  }

  const kbMatch = matchKnowledgeEntry({
    query: message.trim(),
    entries: Array.from(kbMap.values()),
    history: Array.isArray(history) ? history : [],
  });

  // Load connected plugins & custom MCP plugins for user context
  const connectedCatalogRows = db
    .prepare(`SELECT plugin_id, name FROM plugin_connections WHERE user_id = ? AND status = 'connected'`)
    .all(req.user!.id) as Array<{ plugin_id: string; name: string }>;
  const connectedCustomRows = db
    .prepare(`SELECT id, name, tools_json FROM custom_plugins WHERE user_id = ? AND status = 'connected'`)
    .all(req.user!.id) as Array<{ id: string; name: string; tools_json: string }>;

  const connectedPluginsContext = [
    ...connectedCatalogRows.map((c) => {
      const cat = getCatalogPlugin(c.plugin_id);
      return {
        id: c.plugin_id,
        name: c.name,
        tools: cat ? cat.tools.map((t) => t.name) : [],
      };
    }),
    ...connectedCustomRows.map((c) => {
      let toolsList: Array<{ name: string }> = [];
      try {
        toolsList = JSON.parse(c.tools_json || '[]');
      } catch {
        toolsList = [];
      }
      return {
        id: c.id,
        name: c.name,
        tools: toolsList.map((t) => t.name),
      };
    }),
  ];

  // Build context (Project instructions + Memory only if permitted + Expert instructions + Knowledge + Plugins)
  let projectInstr = '';
  if (projectId) {
    const proj = db
      .prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?')
      .get(projectId, req.user!.id) as { instructions: string; use_account_memory: number } | undefined;
    if (proj) {
      projectInstr = proj.instructions;
      const pFiles = db
        .prepare('SELECT name, text_extract FROM project_files WHERE project_id = ? AND user_id = ?')
        .all(projectId, req.user!.id) as Array<{ name: string; text_extract: string }>;
      if (pFiles.length > 0) {
        projectInstr +=
          '\nProject Files:\n' +
          pFiles.map((f) => `[${f.name}]: ${f.text_extract.slice(0, 4000)}`).join('\n');
      }
    }
  }

  const settings = db.prepare('SELECT memory_enabled FROM user_settings WHERE user_id = ?').get(req.user!.id) as
    | { memory_enabled: number }
    | undefined;
  let memoryContext: string[] = [];
  if (settings?.memory_enabled === 1) {
    const allowMem = !projectId
      ? true
      : Boolean(
          (
            db.prepare('SELECT use_account_memory FROM projects WHERE id = ?').get(projectId) as
              | { use_account_memory: number }
              | undefined
          )?.use_account_memory
        );
    if (allowMem) {
      memoryContext = (
        db.prepare('SELECT content FROM user_memory WHERE user_id = ? ORDER BY updated_at DESC LIMIT 12').all(req.user!.id) as Array<{
          content: string;
        }>
      ).map((r) => r.content);
    }
  }

  let resolvedExpertInstr = expertInstructions || '';
  if (expertId && !resolvedExpertInstr) {
    const customExp = db
      .prepare('SELECT instructions FROM custom_experts WHERE id = ? AND user_id = ?')
      .get(expertId, req.user!.id) as { instructions: string } | undefined;
    if (customExp) resolvedExpertInstr = customExp.instructions;
  }

  const systemInstruction = buildAuraSystemInstruction({
    projectInstructions: projectInstr || undefined,
    expertInstructions: resolvedExpertInstr || undefined,
    memoryContext,
    knowledgeContext:
      kbMatch.matched && kbMatch.confidence === 'medium' && kbMatch.entry
        ? [{ question: kbMatch.entry.question, answer: kbMatch.entry.answer }]
        : undefined,
    connectedPluginsContext,
  });

  // Load history (combine prior Firestore turns if local SQLite has only latest turn)
  let historyRows = db
    .prepare('SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY created_at ASC')
    .all(convId) as Array<{ role: 'user' | 'assistant'; content: string }>;

  if (historyRows.length <= 1 && Array.isArray(history) && history.length > 0) {
    const cleanPrior = history
      .filter((m) => (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string' && m.content.trim())
      .slice(-20)
      .map((m) => ({ role: m.role, content: m.content.slice(0, 24000) }));
    historyRows = [...cleanPrior, ...historyRows];
  }

  const chatMessages = historyRows.map((h, idx) =>
    idx === historyRows.length - 1 && h.role === 'user' ? { ...h, attachments } : h
  );

  // SSE headers
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const abortController = new AbortController();
  res.on('close', () => {
    if (!res.writableFinished) {
      abortController.abort();
    }
  });

  const sendEvent = (event: string, data: unknown) => {
    if (!res.writableEnded) {
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    }
  };

  sendEvent('meta', {
    conversationId: convId,
    model: {
      id: selectedModel.id,
      modelId: selectedModel.model_id,
      displayName: selectedModel.display_name,
      provider: selectedModel.provider,
      providerKey: selectedModel.provider_key,
    },
    routing: routingMeta,
  });

  let activeModel = selectedModel;
  let streamedAnyToken = false;

  const countAsUserMessage = !regenerateFromMessageId && !isRetryOfAccepted && !skipQuotaCount;

  // Deterministic Aura Custom Q&A answer for high-confidence matches across all models
  if (!executePluginConfirm && !kbMatch.safetyBlocked && kbMatch.matched && kbMatch.confidence === 'high' && kbMatch.entry) {
    const verifiedAnswer = kbMatch.entry.answer;
    sendEvent('knowledge_match', {
      entryId: kbMatch.entry.id,
      question: kbMatch.entry.question,
      confidence: kbMatch.confidence,
      score: kbMatch.score,
      matchType: kbMatch.matchType,
    });
    sendEvent('token', { text: verifiedAnswer });

    const assistantMsgId = generateId('msg');
    const nowDone = new Date().toISOString();
    db.prepare(
      `INSERT INTO messages (id, conversation_id, role, content, model_id, provider, tokens_in, tokens_out, latency_ms, created_at)
       VALUES (?, ?, 'assistant', ?, ?, ?, 0, 0, 12, ?)`
    ).run(assistantMsgId, convId, verifiedAnswer, activeModel.model_id, activeModel.provider, nowDone);
    db.prepare('UPDATE conversations SET updated_at = ? WHERE id = ?').run(nowDone, convId);

    const inserted = logUsage({
      userId: req.user!.id,
      requestId: cleanRequestId,
      modelId: activeModel.model_id,
      provider: activeModel.provider,
      gateway: 'aura-knowledge',
      tokensIn: 0,
      tokensOut: 0,
      totalTokens: 0,
      usageReported: false,
      messageCounted: countAsUserMessage,
      reportedCost: 0,
      status: 'success',
    });
    if (inserted && countAsUserMessage) {
      db.prepare(`UPDATE users SET free_messages_used = COALESCE(free_messages_used, 0) + 1 WHERE id = ?`).run(
        req.user!.id
      );
    }

    sendEvent('done', {
      messageId: assistantMsgId,
      conversationId: convId,
      requestId: cleanRequestId,
      tokensIn: 0,
      tokensOut: 0,
      totalTokens: 0,
      usageReported: false,
      messageCounted: inserted && countAsUserMessage,
      latencyMs: 12,
      usage: getUserUsageSummary(req.user!.id),
      aborted: false,
    });
    res.end();
    return;
  }

  // Confirmed plugin execution flow
  if (executePluginConfirm && executePluginConfirm.pluginId && executePluginConfirm.toolName) {
    const conn = db
      .prepare(`SELECT * FROM plugin_connections WHERE user_id = ? AND plugin_id = ? AND status = 'connected'`)
      .get(req.user!.id, executePluginConfirm.pluginId) as
      | { encrypted_secret: string; auth_type: string; name: string }
      | undefined;
    const customConn = !conn
      ? (db
          .prepare(`SELECT * FROM custom_plugins WHERE user_id = ? AND id = ? AND status = 'connected'`)
          .get(req.user!.id, executePluginConfirm.pluginId) as
          | { encrypted_secret: string; auth_type: string; mcp_url: string; name: string }
          | undefined)
      : undefined;

    if (!conn && !customConn) {
      sendEvent('token', {
        text: `Plugin "${executePluginConfirm.pluginId}" is not connected. Connect it from the Plugins marketplace before executing tools.`,
      });
      sendEvent('done', {
        messageId: generateId('msg'),
        conversationId: convId,
        latencyMs: 10,
        usageReported: false,
        messageCounted: false,
      });
      res.end();
      return;
    }

    const decryptedSecret = decryptSecret((conn?.encrypted_secret || customConn?.encrypted_secret || ''));
    const toolOut = await executePluginTool({
      pluginId: executePluginConfirm.pluginId,
      toolName: executePluginConfirm.toolName,
      args: executePluginConfirm.args || {},
      decryptedSecret,
      mcpUrl: customConn?.mcp_url || undefined,
      authType: conn?.auth_type || customConn?.auth_type,
    });

    db.prepare(
      `INSERT INTO plugin_audit_logs (id, user_id, plugin_id, tool_name, action, status, summary, created_at)
       VALUES (?, ?, ?, ?, 'execute', ?, ?, ?)`
    ).run(
      generateId('plog'),
      req.user!.id,
      executePluginConfirm.pluginId,
      executePluginConfirm.toolName,
      toolOut.ok ? 'ok' : 'error',
      toolOut.ok ? 'Executed from chat confirmation' : toolOut.error || 'Failed',
      new Date().toISOString()
    );

    const outputText = toolOut.ok
      ? `Executed **${executePluginConfirm.pluginId}.${executePluginConfirm.toolName}**:\n\n\`\`\`json\n${JSON.stringify(toolOut.data, null, 2).slice(0, 6000)}\n\`\`\``
      : `Plugin execution failed for **${executePluginConfirm.pluginId}.${executePluginConfirm.toolName}**: ${toolOut.error || 'Unknown error'}`;

    sendEvent('token', { text: outputText });
    const msgId = generateId('msg');
    db.prepare(
      `INSERT INTO messages (id, conversation_id, role, content, model_id, provider, tokens_in, tokens_out, latency_ms, created_at)
       VALUES (?, ?, 'assistant', ?, ?, ?, 0, 0, 40, ?)`
    ).run(msgId, convId, outputText, activeModel.model_id, activeModel.provider, new Date().toISOString());
    sendEvent('done', {
      messageId: msgId,
      conversationId: convId,
      requestId: cleanRequestId,
      usageReported: false,
      messageCounted: false,
      latencyMs: 40,
      usage: getUserUsageSummary(req.user!.id),
    });
    res.end();
    return;
  }

  const tryStreamWithModel = async (mdl: RegistryModel) => {
    return streamModelChat({
      userId: req.user!.id,
      requestId: cleanRequestId,
      countAsUserMessage,
      model: mdl,
      messages: chatMessages,
      systemInstruction,
      reasoningEffort,
      webSearch: Boolean(webSearch),
      deepResearch: Boolean(deepResearch),
      signal: abortController.signal,
      onToken: (token) => {
        streamedAnyToken = true;
        sendEvent('token', { text: token });
      },
    });
  };

  try {
    let result;
    const candidateModels = routingMeta.auto
      ? [selectedModel, ...getEnabledChatModels(req.user!.id).filter((m) => m.id !== selectedModel.id)]
      : [selectedModel];

    let lastErr: unknown = null;
    for (let i = 0; i < candidateModels.length; i += 1) {
      const candidate = candidateModels[i];
      if (i > 0) {
        activeModel = candidate;
        sendEvent('meta', {
          conversationId: convId,
          model: {
            id: activeModel.id,
            modelId: activeModel.model_id,
            displayName: activeModel.display_name,
            provider: activeModel.provider,
            providerKey: activeModel.provider_key,
          },
          routing: {
            ...routingMeta,
            reason: `Switched to verified free model ${activeModel.display_name}`,
          },
        });
      }
      try {
        result = await tryStreamWithModel(candidate);
        lastErr = null;
        break;
      } catch (err) {
        lastErr = err;
        if (streamedAnyToken || abortController.signal.aborted) {
          throw err;
        }
      }
    }

    if (!result) {
      throw lastErr || new Error('All free AI models are currently unavailable.');
    }

    const assistantMsgId = generateId('msg');
    if (result.fullText.trim().length > 0) {
      db.prepare(
        `INSERT INTO messages (id, conversation_id, role, content, model_id, provider, tokens_in, tokens_out, latency_ms, created_at)
         VALUES (?, ?, 'assistant', ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        assistantMsgId,
        convId,
        result.fullText,
        activeModel.model_id,
        activeModel.provider,
        result.tokensIn ?? 0,
        result.tokensOut ?? 0,
        result.latencyMs,
        new Date().toISOString()
      );
      db.prepare('UPDATE conversations SET updated_at = ? WHERE id = ?').run(new Date().toISOString(), convId);
    }

    sendEvent('done', {
      messageId: assistantMsgId,
      conversationId: convId,
      requestId: cleanRequestId,
      tokensIn: result.tokensIn,
      tokensOut: result.tokensOut,
      totalTokens: result.totalTokens,
      usageReported: result.usageReported,
      messageCounted: result.messageCounted,
      latencyMs: result.latencyMs,
      usage: getUserUsageSummary(req.user!.id),
      aborted: abortController.signal.aborted,
    });
    res.end();
  } catch (err) {
    sendEvent('error', {
      error: formatAiError(err, 'Model generation failed.'),
    });
    res.end();
  }
});

// ---------- Compare Mode Consensus Synthesizer ----------
app.post('/api/chat/consensus', requireAuth, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const { prompt, responses } = req.body as {
    prompt?: string;
    responses?: Array<{
      modelId: string;
      displayName: string;
      provider: string;
      providerKey: string;
      content: string;
    }>;
  };
  if (!prompt || !prompt.trim() || !Array.isArray(responses) || responses.length === 0) {
    res.status(400).json({ error: 'Prompt and model responses are required to generate consensus.' });
    return;
  }

  try {
    const result = await generateCompareConsensus({
      userId: req.user!.id,
      prompt: prompt.trim(),
      responses: responses.slice(0, 5),
    });
    res.json({
      ...result,
      generatedAt: new Date().toISOString(),
    });
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Failed to synthesize consensus.') });
  }
});

// ---------- Voice Audio Transcription ----------
app.post('/api/audio/transcribe', requireAuth, rateLimit(30), async (req: AuthenticatedRequest, res) => {
  const { audioBase64, mimeType, language } = req.body as {
    audioBase64?: string;
    mimeType?: string;
    language?: string;
  };

  if (!audioBase64 || typeof audioBase64 !== 'string' || !audioBase64.trim()) {
    res.status(400).json({ error: 'Audio recording data is required.' });
    return;
  }

  if (audioBase64.length > 14_000_000) {
    res.status(413).json({ error: 'Audio clip is too large. Please keep voice clips under 2 minutes.' });
    return;
  }

  try {
    const result = await transcribeAudioWithGemini({
      userId: req.user!.id,
      audioBase64,
      mimeType: typeof mimeType === 'string' && mimeType.trim() ? mimeType.trim() : 'audio/webm',
      language: typeof language === 'string' ? language : 'en',
    });
    res.json(result);
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Failed to transcribe audio.') });
  }
});

// ---------- Voice Audio Speech (TTS — HeyGen Voice Turbo Free) ----------
app.post('/api/audio/tts', requireAuth, rateLimit(30), async (req: AuthenticatedRequest, res) => {
  const { text, voice, speed } = req.body as {
    text?: string;
    voice?: string;
    speed?: number;
  };
  if (!text || typeof text !== 'string' || !text.trim()) {
    res.status(400).json({ error: 'Text is required for speech synthesis.' });
    return;
  }
  try {
    const ttsOut = await synthesizeHeygenSpeech({
      userId: req.user!.id,
      text: text.trim(),
      voice: typeof voice === 'string' ? voice : undefined,
      speed: typeof speed === 'number' ? speed : undefined,
    });
    if (req.query.format === 'raw') {
      res.setHeader('Content-Type', 'audio/pcm; rate=24000');
      res.setHeader('Cache-Control', 'no-store');
      res.send(ttsOut.audioBuffer);
      return;
    }
    res.json({
      audioBase64: ttsOut.audioBuffer.toString('base64'),
      sampleRate: ttsOut.sampleRate,
      channels: ttsOut.channels,
      bitDepth: ttsOut.bitDepth,
      format: ttsOut.format,
      model: ttsOut.model,
      latencyMs: ttsOut.latencyMs,
    });
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Text-to-speech synthesis failed.') });
  }
});

// ---------- Aura Knowledge Base (Custom Q&A) ----------
app.get('/api/knowledge', async (req, res) => {
  const { user } = await getUserFromRequest(req);
  const includeAll = user?.role === 'admin' && req.query.all === 'true';
  const rows = (
    includeAll
      ? db.prepare('SELECT * FROM aura_knowledge ORDER BY updated_at DESC').all()
      : db.prepare('SELECT * FROM aura_knowledge WHERE published = 1 ORDER BY updated_at DESC').all()
  ) as Array<{
    id: string;
    question: string;
    aliases_json: string;
    keywords_json: string;
    category: string;
    answer: string;
    published: number;
    updated_at: string;
    updated_by: string;
  }>;

  res.json(
    rows.map((r) => ({
      id: r.id,
      question: r.question,
      aliases: JSON.parse(r.aliases_json || '[]'),
      keywords: JSON.parse(r.keywords_json || '[]'),
      category: r.category,
      answer: r.answer,
      published: r.published === 1,
      updatedAt: r.updated_at,
      updatedBy: r.updated_by,
    }))
  );
});

app.post('/api/knowledge/match', requireAuth, (req: AuthenticatedRequest, res) => {
  const { query, entries } = req.body as { query?: string; entries?: KnowledgeEntry[] };
  if (!query || !query.trim()) {
    res.status(400).json({ error: 'Query string is required.' });
    return;
  }
  const rows = db.prepare('SELECT * FROM aura_knowledge').all() as Array<{
    id: string;
    question: string;
    aliases_json: string;
    keywords_json: string;
    category: string;
    answer: string;
    published: number;
    updated_at: string;
    updated_by: string;
  }>;
  const map = new Map<string, KnowledgeEntry>();
  for (const r of rows) {
    map.set(r.id, {
      id: r.id,
      question: r.question,
      aliases: JSON.parse(r.aliases_json || '[]'),
      keywords: JSON.parse(r.keywords_json || '[]'),
      category: r.category,
      answer: r.answer,
      published: r.published === 1,
      updatedAt: r.updated_at,
      updatedBy: r.updated_by,
    });
  }
  if (Array.isArray(entries)) {
    for (const e of entries) {
      if (e && typeof e.id === 'string') map.set(e.id, e);
    }
  }
  const result = matchKnowledgeEntry({ query: query.trim(), entries: Array.from(map.values()) });
  res.json(result);
});

app.post('/api/knowledge', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { question, aliases = [], keywords = [], category = 'General', answer, published = true } = req.body as {
    question?: string;
    aliases?: string[];
    keywords?: string[];
    category?: string;
    answer?: string;
    published?: boolean;
  };
  if (!question?.trim() || !answer?.trim()) {
    res.status(400).json({ error: 'Question and verified answer are required.' });
    return;
  }
  const id = generateId('kb');
  const now = new Date().toISOString();
  const actor = req.user!.email || req.user!.name;
  db.prepare(
    `INSERT INTO aura_knowledge (id, question, aliases_json, keywords_json, category, answer, published, updated_at, updated_by)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    question.trim(),
    JSON.stringify(Array.isArray(aliases) ? aliases.filter(Boolean) : []),
    JSON.stringify(Array.isArray(keywords) ? keywords.filter(Boolean) : []),
    (category || 'General').trim(),
    answer.trim(),
    published ? 1 : 0,
    now,
    actor
  );
  db.prepare(
    `INSERT INTO aura_knowledge_history (id, entry_id, action, question, changed_by, changed_at, summary)
     VALUES (?, ?, 'create', ?, ?, ?, ?)`
  ).run(generateId('kbh'), id, question.trim(), actor, now, `Created entry in ${category || 'General'}`);

  res.status(201).json({
    id,
    question: question.trim(),
    aliases: Array.isArray(aliases) ? aliases.filter(Boolean) : [],
    keywords: Array.isArray(keywords) ? keywords.filter(Boolean) : [],
    category: (category || 'General').trim(),
    answer: answer.trim(),
    published: Boolean(published),
    updatedAt: now,
    updatedBy: actor,
  });
});

app.patch('/api/knowledge/:id', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const existing = db.prepare('SELECT * FROM aura_knowledge WHERE id = ?').get(req.params.id) as
    | {
        id: string;
        question: string;
        aliases_json: string;
        keywords_json: string;
        category: string;
        answer: string;
        published: number;
      }
    | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Knowledge entry not found.' });
    return;
  }
  const { question, aliases, keywords, category, answer, published } = req.body as {
    question?: string;
    aliases?: string[];
    keywords?: string[];
    category?: string;
    answer?: string;
    published?: boolean;
  };
  const now = new Date().toISOString();
  const actor = req.user!.email || req.user!.name;
  const nextQuestion = question !== undefined ? question.trim() : existing.question;
  const nextAliases = aliases !== undefined ? aliases.filter(Boolean) : JSON.parse(existing.aliases_json || '[]');
  const nextKeywords = keywords !== undefined ? keywords.filter(Boolean) : JSON.parse(existing.keywords_json || '[]');
  const nextCategory = category !== undefined ? category.trim() || 'General' : existing.category;
  const nextAnswer = answer !== undefined ? answer.trim() : existing.answer;
  const nextPublished = published !== undefined ? (published ? 1 : 0) : existing.published;

  db.prepare(
    `UPDATE aura_knowledge
     SET question = ?, aliases_json = ?, keywords_json = ?, category = ?, answer = ?, published = ?, updated_at = ?, updated_by = ?
     WHERE id = ?`
  ).run(
    nextQuestion,
    JSON.stringify(nextAliases),
    JSON.stringify(nextKeywords),
    nextCategory,
    nextAnswer,
    nextPublished,
    now,
    actor,
    req.params.id
  );
  const actionType =
    published !== undefined && (published ? 1 : 0) !== existing.published
      ? published
        ? 'publish'
        : 'unpublish'
      : 'update';
  db.prepare(
    `INSERT INTO aura_knowledge_history (id, entry_id, action, question, changed_by, changed_at, summary)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(generateId('kbh'), req.params.id, actionType, nextQuestion, actor, now, `Updated "${nextQuestion}"`);

  res.json({
    id: req.params.id,
    question: nextQuestion,
    aliases: nextAliases,
    keywords: nextKeywords,
    category: nextCategory,
    answer: nextAnswer,
    published: nextPublished === 1,
    updatedAt: now,
    updatedBy: actor,
  });
});

app.delete('/api/knowledge/:id', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const existing = db.prepare('SELECT question FROM aura_knowledge WHERE id = ?').get(req.params.id) as
    | { question: string }
    | undefined;
  db.prepare('DELETE FROM aura_knowledge WHERE id = ?').run(req.params.id);
  if (existing) {
    db.prepare(
      `INSERT INTO aura_knowledge_history (id, entry_id, action, question, changed_by, changed_at, summary)
       VALUES (?, ?, 'delete', ?, ?, ?, ?)`
    ).run(
      generateId('kbh'),
      req.params.id,
      existing.question,
      req.user!.email || req.user!.name,
      new Date().toISOString(),
      `Deleted "${existing.question}"`
    );
  }
  res.json({ ok: true });
});

app.get('/api/knowledge/history', requireAuth, requireAdmin, (_req: AuthenticatedRequest, res) => {
  res.json(db.prepare('SELECT * FROM aura_knowledge_history ORDER BY changed_at DESC LIMIT 60').all());
});

// ---------- Aura Plugin Marketplace & Custom MCP Servers ----------
app.get('/api/plugins/catalog', (_req, res) => {
  res.json({
    categories: PLUGIN_CATEGORIES,
    plugins: PLUGIN_CATALOG.map((p) => ({
      ...p,
      oauthConfigured: p.oauthProviderId ? Boolean(getOAuthConfigForProvider(p.oauthProviderId)) : false,
    })),
  });
});

app.get('/api/plugins/installed', requireAuth, (req: AuthenticatedRequest, res) => {
  const connections = db
    .prepare(
      `SELECT id, plugin_id, name, category, auth_type, status, account_label, masked_secret, scopes_json, permission_mode, connected_at, updated_at
       FROM plugin_connections WHERE user_id = ? ORDER BY updated_at DESC`
    )
    .all(req.user!.id) as Array<Record<string, unknown>>;

  const customPlugins = db
    .prepare(
      `SELECT id, source_type, name, description, category, mcp_url, auth_type, masked_secret, oauth_client_id, tools_json, manifest_json, status, verified_at, created_at, updated_at
       FROM custom_plugins WHERE user_id = ? ORDER BY updated_at DESC`
    )
    .all(req.user!.id) as Array<Record<string, unknown>>;

  let settings = db.prepare('SELECT * FROM plugin_settings WHERE user_id = ?').get(req.user!.id) as
    | { browse_directory: number; default_permission: string; updated_at: string }
    | undefined;
  if (!settings) {
    const now = new Date().toISOString();
    db.prepare(
      `INSERT OR IGNORE INTO plugin_settings (user_id, browse_directory, default_permission, updated_at) VALUES (?, 1, 'allow_low_risk', ?)`
    ).run(req.user!.id, now);
    settings = { browse_directory: 1, default_permission: 'allow_low_risk', updated_at: now };
  }

  const auditLogs = db
    .prepare('SELECT * FROM plugin_audit_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(req.user!.id);

  res.json({
    connections: connections.map((c) => ({
      ...c,
      scopes: JSON.parse(String(c.scopes_json || '[]')),
    })),
    customPlugins: customPlugins.map((c) => ({
      ...c,
      tools: JSON.parse(String(c.tools_json || '[]')),
      manifest: JSON.parse(String(c.manifest_json || '{}')),
    })),
    settings: {
      browseDirectory: settings.browse_directory === 1,
      defaultPermission: settings.default_permission,
    },
    auditLogs,
  });
});

app.patch('/api/plugins/settings', requireAuth, (req: AuthenticatedRequest, res) => {
  const { browseDirectory, defaultPermission } = req.body as {
    browseDirectory?: boolean;
    defaultPermission?: string;
  };
  const validPermissions = ['allow_low_risk', 'ask', 'strict'];
  const perm = defaultPermission && validPermissions.includes(defaultPermission) ? defaultPermission : undefined;
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO plugin_settings (user_id, browse_directory, default_permission, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET
       browse_directory = COALESCE(?, browse_directory),
       default_permission = COALESCE(?, default_permission),
       updated_at = ?`
  ).run(
    req.user!.id,
    browseDirectory === undefined ? 1 : browseDirectory ? 1 : 0,
    perm || 'allow_low_risk',
    now,
    browseDirectory === undefined ? null : browseDirectory ? 1 : 0,
    perm || null,
    now
  );

  const row = db.prepare('SELECT * FROM plugin_settings WHERE user_id = ?').get(req.user!.id) as {
    browse_directory: number;
    default_permission: string;
  };
  res.json({
    browseDirectory: row.browse_directory === 1,
    defaultPermission: row.default_permission,
  });
});

app.get('/api/plugins/oauth/:providerId/url', requireAuth, (req: AuthenticatedRequest, res) => {
  const pluginId = String(req.query.pluginId || req.params.providerId);
  const plugin = getCatalogPlugin(pluginId);
  const providerId = plugin?.oauthProviderId || req.params.providerId;
  const config = getOAuthConfigForProvider(providerId);

  const originUrl =
    process.env.APP_URL ||
    `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000'}`;
  const redirectUri = `${originUrl.replace(/\/$/, '')}/api/plugins/oauth/${providerId}/callback`;

  if (!config) {
    res.status(400).json({
      configured: false,
      redirectUri,
      error: `OAuth client credentials for "${providerId}" are not configured on the server. Register callback URI ${redirectUri} or use API Key / PAT fallback if supported.`,
    });
    return;
  }

  const pkce = generatePkcePair();
  const state = signOAuthState({
    userId: req.user!.id,
    pluginId,
    providerId,
    codeVerifier: pkce.verifier,
  });

  const authParams = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    state,
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
    ...(config.scopes.length > 0 ? { scope: config.scopes.join(' ') } : {}),
    ...(config.extraAuthParams || {}),
  });

  res.json({
    configured: true,
    redirectUri,
    url: `${config.authUrl}?${authParams.toString()}`,
  });
});

app.get('/api/plugins/oauth/:providerId/callback', async (req, res) => {
  const code = String(req.query.code || '');
  const stateToken = String(req.query.state || '');
  const oauthErr = String(req.query.error || '');

  const parsedState = verifyOAuthState(stateToken);
  if (!parsedState) {
    res.status(400).send(renderOAuthPopupResultHtml({ ok: false, pluginId: req.params.providerId, error: 'Invalid or expired OAuth state.' }));
    return;
  }
  if (oauthErr || !code) {
    res.status(400).send(renderOAuthPopupResultHtml({ ok: false, pluginId: parsedState.pluginId, error: oauthErr || 'Missing authorization code.' }));
    return;
  }

  const config = getOAuthConfigForProvider(parsedState.providerId);
  if (!config) {
    res.status(400).send(renderOAuthPopupResultHtml({ ok: false, pluginId: parsedState.pluginId, error: 'Provider OAuth credentials are not configured.' }));
    return;
  }

  const originUrl =
    process.env.APP_URL ||
    `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000'}`;
  const redirectUri = `${originUrl.replace(/\/$/, '')}/api/plugins/oauth/${parsedState.providerId}/callback`;

  try {
    const tokenResp = await fetch(config.tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: config.clientId,
        client_secret: config.clientSecret,
        code_verifier: parsedState.codeVerifier,
      }).toString(),
    });
    const tokenJson = (await tokenResp.json()) as { access_token?: string; error?: string; error_description?: string };
    if (!tokenResp.ok || !tokenJson.access_token) {
      res.status(400).send(
        renderOAuthPopupResultHtml({
          ok: false,
          pluginId: parsedState.pluginId,
          error: tokenJson.error_description || tokenJson.error || 'Token exchange failed.',
        })
      );
      return;
    }

    const plugin = getCatalogPlugin(parsedState.pluginId);
    const now = new Date().toISOString();
    const encrypted = encryptSecret(tokenJson.access_token);
    const masked = maskSecret(tokenJson.access_token);
    const label = `${plugin?.name || parsedState.providerId} OAuth (${masked})`;

    db.prepare(
      `INSERT INTO plugin_connections (id, user_id, plugin_id, name, category, auth_type, status, account_label, encrypted_secret, masked_secret, scopes_json, permission_mode, metadata_json, connected_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'oauth2', 'connected', ?, ?, ?, ?, 'allow_low_risk', '{}', ?, ?)
       ON CONFLICT(user_id, plugin_id) DO UPDATE SET
         status = 'connected',
         account_label = excluded.account_label,
         encrypted_secret = excluded.encrypted_secret,
         masked_secret = excluded.masked_secret,
         updated_at = excluded.updated_at`
    ).run(
      generateId('plg'),
      parsedState.userId,
      parsedState.pluginId,
      plugin?.name || parsedState.pluginId,
      plugin?.category || 'Other',
      label,
      encrypted,
      masked,
      JSON.stringify(config.scopes),
      now,
      now
    );

    res.send(
      renderOAuthPopupResultHtml({
        ok: true,
        pluginId: parsedState.pluginId,
        accountLabel: label,
      })
    );
  } catch (err) {
    res.status(500).send(
      renderOAuthPopupResultHtml({
        ok: false,
        pluginId: parsedState.pluginId,
        error: err instanceof Error ? err.message : 'OAuth callback error.',
      })
    );
  }
});

app.post('/api/plugins/connect/apikey', requireAuth, async (req: AuthenticatedRequest, res) => {
  const { pluginId, apiKey } = req.body as { pluginId?: string; apiKey?: string };
  if (!pluginId || !apiKey) {
    res.status(400).json({ error: 'Plugin ID and API key/token are required.' });
    return;
  }
  const plugin = getCatalogPlugin(pluginId);
  if (!plugin) {
    res.status(404).json({ error: 'Plugin not found in marketplace catalog.' });
    return;
  }
  if (plugin.authType === 'coming_soon') {
    res.status(400).json({ error: plugin.comingSoonReason || 'This plugin is coming soon.' });
    return;
  }

  const verification = await verifyProviderApiKey(pluginId, apiKey);
  if (!verification.ok) {
    res.status(400).json({ error: verification.error || 'Provider rejected API credentials.' });
    return;
  }

  const now = new Date().toISOString();
  const id = generateId('plg');
  const encrypted = encryptSecret(apiKey.trim());
  const masked = maskSecret(apiKey.trim());

  db.prepare(
    `INSERT INTO plugin_connections (id, user_id, plugin_id, name, category, auth_type, status, account_label, encrypted_secret, masked_secret, scopes_json, permission_mode, metadata_json, connected_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'api_key', 'connected', ?, ?, ?, '[]', 'allow_low_risk', '{}', ?, ?)
     ON CONFLICT(user_id, plugin_id) DO UPDATE SET
       status = 'connected',
       auth_type = 'api_key',
       account_label = excluded.account_label,
       encrypted_secret = excluded.encrypted_secret,
       masked_secret = excluded.masked_secret,
       updated_at = excluded.updated_at`
  ).run(id, req.user!.id, pluginId, plugin.name, plugin.category, verification.accountLabel, encrypted, masked, now, now);

  db.prepare(
    `INSERT INTO plugin_audit_logs (id, user_id, plugin_id, tool_name, action, status, summary, created_at)
     VALUES (?, ?, ?, '', 'connect_apikey', 'ok', ?, ?)`
  ).run(generateId('plog'), req.user!.id, pluginId, `Verified & connected (${verification.accountLabel})`, now);

  res.json({
    ok: true,
    pluginId,
    status: 'connected',
    accountLabel: verification.accountLabel,
    maskedSecret: masked,
  });
});

app.post('/api/plugins/custom', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, description = '', category = 'Other', instructions = '', tools = [] } = req.body as {
    name?: string;
    description?: string;
    category?: string;
    instructions?: string;
    tools?: Array<{ name: string; description?: string }>;
  };
  if (!name || !name.trim()) {
    res.status(400).json({ error: 'Plugin name is required.' });
    return;
  }
  const id = generateId('cplg');
  const now = new Date().toISOString();
  const cleanTools = Array.isArray(tools) ? tools.filter((t) => t && typeof t.name === 'string' && t.name.trim()) : [];
  const manifest = { name: name.trim(), description: description.trim(), category, instructions: instructions.trim() };

  db.prepare(
    `INSERT INTO custom_plugins (id, user_id, source_type, name, description, category, auth_type, tools_json, manifest_json, status, verified_at, created_at, updated_at)
     VALUES (?, ?, 'created', ?, ?, ?, 'none', ?, ?, 'connected', ?, ?, ?)`
  ).run(
    id,
    req.user!.id,
    name.trim(),
    description.trim(),
    category,
    JSON.stringify(cleanTools),
    JSON.stringify(manifest),
    now,
    now,
    now
  );

  res.status(201).json({
    id,
    source_type: 'created',
    name: name.trim(),
    description: description.trim(),
    category,
    auth_type: 'none',
    tools: cleanTools,
    manifest,
    status: 'connected',
    verified_at: now,
  });
});

app.post('/api/plugins/upload/validate', requireAuth, async (req: AuthenticatedRequest, res) => {
  const { fileName, fileBase64 } = req.body as { fileName?: string; fileBase64?: string };
  if (!fileName || !fileBase64) {
    res.status(400).json({ valid: false, errors: ['File name and archive payload are required.'] });
    return;
  }
  try {
    const cleanB64 = fileBase64.replace(/^data:[^;]+;base64,/, '');
    const buffer = Buffer.from(cleanB64, 'base64');
    const report = await validatePluginArchiveBuffer({ filename: fileName, buffer });
    res.json(report);
  } catch (err) {
    res.status(400).json({ valid: false, errors: [err instanceof Error ? err.message : 'Failed to parse archive.'] });
  }
});

app.post('/api/plugins/upload', requireAuth, async (req: AuthenticatedRequest, res) => {
  const { fileName, fileBase64 } = req.body as { fileName?: string; fileBase64?: string };
  if (!fileName || !fileBase64) {
    res.status(400).json({ error: 'File name and archive payload are required.' });
    return;
  }
  try {
    const cleanB64 = fileBase64.replace(/^data:[^;]+;base64,/, '');
    const buffer = Buffer.from(cleanB64, 'base64');
    const report = await validatePluginArchiveBuffer({ filename: fileName, buffer });
    if (!report.valid || !report.manifest) {
      res.status(400).json({ error: report.errors[0] || 'Archive failed security validation.', report });
      return;
    }

    const id = generateId('uplg');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO custom_plugins (id, user_id, source_type, name, description, category, auth_type, tools_json, manifest_json, status, verified_at, created_at, updated_at)
       VALUES (?, ?, 'uploaded', ?, ?, ?, 'none', ?, ?, 'connected', ?, ?, ?)`
    ).run(
      id,
      req.user!.id,
      report.manifest.name,
      report.manifest.description,
      report.manifest.category || 'Developer Tools',
      JSON.stringify(report.manifest.tools || []),
      JSON.stringify({ ...report.manifest, filesScanned: report.filesScanned, totalSize: report.totalSizeBytes }),
      now,
      now,
      now
    );

    res.status(201).json({
      id,
      source_type: 'uploaded',
      name: report.manifest.name,
      description: report.manifest.description,
      category: report.manifest.category || 'Developer Tools',
      tools: report.manifest.tools || [],
      manifest: report.manifest,
      status: 'connected',
      verified_at: now,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Plugin archive upload failed.' });
  }
});

app.post('/api/plugins/mcp', requireAuth, async (req: AuthenticatedRequest, res) => {
  const {
    name,
    serverUrl,
    authType = 'none',
    bearerToken = '',
    oauthClientId = '',
    oauthClientSecret = '',
    acknowledgedRisk = false,
  } = req.body as {
    name?: string;
    serverUrl?: string;
    authType?: 'none' | 'api_key' | 'oauth2';
    bearerToken?: string;
    oauthClientId?: string;
    oauthClientSecret?: string;
    acknowledgedRisk?: boolean;
  };

  if (!acknowledgedRisk) {
    res.status(400).json({ error: 'Please acknowledge the external MCP server security notice before connecting.' });
    return;
  }
  if (!name?.trim() || !serverUrl?.trim()) {
    res.status(400).json({ error: 'MCP server name and URL are required.' });
    return;
  }

  const authHeader: Record<string, string> = {};
  if (authType === 'api_key' && bearerToken.trim()) {
    authHeader.Authorization = `Bearer ${bearerToken.trim()}`;
  }

  const probe = await probeMcpServer({ serverUrl: serverUrl.trim(), authHeader });
  if (!probe.ok) {
    res.status(400).json({ error: probe.error || 'Failed to verify MCP server connection.' });
    return;
  }

  const id = generateId('mcp');
  const now = new Date().toISOString();
  const encSecret = bearerToken.trim() ? encryptSecret(bearerToken.trim()) : '';
  const masked = bearerToken.trim() ? maskSecret(bearerToken.trim()) : '';
  const encClientSecret = oauthClientSecret.trim() ? encryptSecret(oauthClientSecret.trim()) : '';

  db.prepare(
    `INSERT INTO custom_plugins (
      id, user_id, source_type, name, description, category, mcp_url, auth_type,
      encrypted_secret, masked_secret, oauth_client_id, oauth_client_secret_enc,
      tools_json, manifest_json, status, verified_at, created_at, updated_at
    ) VALUES (?, ?, 'mcp', ?, ?, 'Developer Tools', ?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, ?, ?)`
  ).run(
    id,
    req.user!.id,
    name.trim(),
    probe.serverInfo?.name ? `MCP Server (${probe.serverInfo.name})` : 'Custom MCP Server',
    serverUrl.trim(),
    authType,
    encSecret,
    masked,
    oauthClientId.trim(),
    encClientSecret,
    JSON.stringify(probe.tools),
    JSON.stringify({ serverInfo: probe.serverInfo || {}, discoveredToolCount: probe.tools.length }),
    now,
    now,
    now
  );

  res.status(201).json({
    id,
    source_type: 'mcp',
    name: name.trim(),
    mcp_url: serverUrl.trim(),
    auth_type: authType,
    masked_secret: masked,
    tools: probe.tools,
    serverInfo: probe.serverInfo,
    status: 'connected',
    verified_at: now,
  });
});

app.post('/api/plugins/:id/disconnect', requireAuth, (req: AuthenticatedRequest, res) => {
  const now = new Date().toISOString();
  db.prepare(`UPDATE plugin_connections SET status = 'disconnected', encrypted_secret = '', masked_secret = '', updated_at = ? WHERE user_id = ? AND plugin_id = ?`).run(
    now,
    req.user!.id,
    req.params.id
  );
  db.prepare(`UPDATE custom_plugins SET status = 'disconnected', updated_at = ? WHERE user_id = ? AND id = ?`).run(
    now,
    req.user!.id,
    req.params.id
  );
  res.json({ ok: true });
});

app.post('/api/plugins/:id/reconnect', requireAuth, async (req: AuthenticatedRequest, res) => {
  const custom = db
    .prepare('SELECT * FROM custom_plugins WHERE user_id = ? AND id = ?')
    .get(req.user!.id, req.params.id) as
    | { id: string; source_type: string; mcp_url: string; auth_type: string; encrypted_secret: string }
    | undefined;

  if (custom && custom.source_type === 'mcp' && custom.mcp_url) {
    const secret = decryptSecret(custom.encrypted_secret);
    const probe = await probeMcpServer({
      serverUrl: custom.mcp_url,
      authHeader: secret ? { Authorization: `Bearer ${secret}` } : {},
    });
    if (!probe.ok) {
      res.status(400).json({ error: probe.error || 'MCP server health check failed.' });
      return;
    }
    const now = new Date().toISOString();
    db.prepare(`UPDATE custom_plugins SET status = 'connected', tools_json = ?, verified_at = ?, updated_at = ? WHERE id = ?`).run(
      JSON.stringify(probe.tools),
      now,
      now,
      custom.id
    );
    res.json({ ok: true, status: 'connected', tools: probe.tools });
    return;
  }

  if (custom) {
    db.prepare(`UPDATE custom_plugins SET status = 'connected', updated_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      custom.id
    );
    res.json({ ok: true, status: 'connected' });
    return;
  }

  res.status(400).json({ error: 'Please re-authenticate or enter credentials to reconnect this plugin.' });
});

app.patch('/api/plugins/:id/permission', requireAuth, (req: AuthenticatedRequest, res) => {
  const { permissionMode } = req.body as { permissionMode?: string };
  if (!permissionMode || !['allow_low_risk', 'ask', 'strict'].includes(permissionMode)) {
    res.status(400).json({ error: 'Invalid permission mode.' });
    return;
  }
  db.prepare(`UPDATE plugin_connections SET permission_mode = ?, updated_at = ? WHERE user_id = ? AND plugin_id = ?`).run(
    permissionMode,
    new Date().toISOString(),
    req.user!.id,
    req.params.id
  );
  res.json({ ok: true, permissionMode });
});

app.delete('/api/plugins/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM plugin_connections WHERE user_id = ? AND (plugin_id = ? OR id = ?)').run(
    req.user!.id,
    req.params.id,
    req.params.id
  );
  db.prepare('DELETE FROM custom_plugins WHERE user_id = ? AND id = ?').run(req.user!.id, req.params.id);
  res.json({ ok: true });
});

app.post('/api/plugins/execute', requireAuth, rateLimit(30), async (req: AuthenticatedRequest, res) => {
  const { pluginId, toolName, args = {}, confirmed = false } = req.body as {
    pluginId?: string;
    toolName?: string;
    args?: Record<string, unknown>;
    confirmed?: boolean;
  };
  if (!pluginId || !toolName) {
    res.status(400).json({ error: 'pluginId and toolName are required.' });
    return;
  }

  const catalogDef = getCatalogPlugin(pluginId);
  const toolDef = catalogDef?.tools.find((t) => t.name === toolName);
  const isWriteOrRisky = toolDef ? !toolDef.readOnly : true;
  if (isWriteOrRisky && !confirmed) {
    res.status(409).json({
      requiresConfirmation: true,
      pluginId,
      toolName,
      message: `Confirm before executing "${toolName}" on ${catalogDef?.name || pluginId}.`,
    });
    return;
  }

  const conn = db
    .prepare(`SELECT * FROM plugin_connections WHERE user_id = ? AND plugin_id = ? AND status = 'connected'`)
    .get(req.user!.id, pluginId) as { encrypted_secret: string; auth_type: string } | undefined;
  const custom = !conn
    ? (db
        .prepare(`SELECT * FROM custom_plugins WHERE user_id = ? AND id = ? AND status = 'connected'`)
        .get(req.user!.id, pluginId) as { encrypted_secret: string; auth_type: string; mcp_url: string } | undefined)
    : undefined;

  if (!conn && !custom) {
    res.status(404).json({ error: 'Connected plugin not found.' });
    return;
  }

  const decryptedSecret = decryptSecret(conn?.encrypted_secret || custom?.encrypted_secret || '');
  const result = await executePluginTool({
    pluginId,
    toolName,
    args,
    decryptedSecret,
    mcpUrl: custom?.mcp_url || undefined,
    authType: conn?.auth_type || custom?.auth_type,
  });

  db.prepare(
    `INSERT INTO plugin_audit_logs (id, user_id, plugin_id, tool_name, action, status, summary, created_at)
     VALUES (?, ?, ?, ?, 'execute', ?, ?, ?)`
  ).run(
    generateId('plog'),
    req.user!.id,
    pluginId,
    toolName,
    result.ok ? 'ok' : 'error',
    result.ok ? 'Success' : result.error || 'Failed',
    new Date().toISOString()
  );

  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

// ---------- Model Comparison ----------
app.get('/api/compare', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM comparisons WHERE user_id = ? ORDER BY created_at DESC LIMIT 30')
    .all(req.user!.id) as Array<Record<string, unknown>>;
  res.json(
    rows.map((r) => ({
      ...r,
      models: JSON.parse(String(r.models_json || '[]')),
      results: JSON.parse(String(r.results_json || '[]')),
    }))
  );
});

app.post('/api/compare', requireAuth, rateLimit(15), async (req: AuthenticatedRequest, res) => {
  const quota = checkUserQuota(req.user!.id);
  if (!quota.allowed) {
    res.status(402).json({ code: quota.code, error: quota.error, usage: quota.usage });
    return;
  }
  const { prompt, modelIds } = req.body as { prompt?: string; modelIds?: string[] };
  if (!prompt || !prompt.trim() || !Array.isArray(modelIds) || modelIds.length < 2 || modelIds.length > 4) {
    res.status(400).json({ error: 'Provide a prompt and select between 2 and 4 models.' });
    return;
  }

  const models = modelIds
    .map((id) => db.prepare('SELECT * FROM models WHERE id = ? OR model_id = ?').get(id, id) as RegistryModel | undefined)
    .filter(Boolean) as RegistryModel[];

  if (models.length < 2) {
    res.status(400).json({ error: 'At least 2 valid models from the registry are required.' });
    return;
  }

  const systemInstruction = buildAuraSystemInstruction();

  const results = await Promise.all(
    models.map(async (model) => {
      try {
        await assertModelAllowed(model);
        let text = '';
        const out = await streamModelChat({
          userId: req.user!.id,
          model,
          messages: [{ role: 'user', content: prompt.trim() }],
          systemInstruction,
          onToken: (t) => {
            text += t;
          },
        });
        return {
          modelId: model.id,
          apiModelId: model.model_id,
          displayName: model.display_name,
          provider: model.provider,
          providerKey: model.provider_key,
          response: text,
          latencyMs: out.latencyMs,
          tokensIn: out.tokensIn,
          tokensOut: out.tokensOut,
          estimatedCost: 0,
          error: null,
        };
      } catch (err) {
        return {
          modelId: model.id,
          apiModelId: model.model_id,
          displayName: model.display_name,
          provider: model.provider,
          providerKey: model.provider_key,
          response: '',
          latencyMs: 0,
          tokensIn: 0,
          tokensOut: 0,
          estimatedCost: 0,
          error: formatAiError(err, 'Model unavailable'),
        };
      }
    })
  );

  const compId = generateId('cmp');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO comparisons (id, user_id, prompt, models_json, results_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(compId, req.user!.id, prompt.trim(), JSON.stringify(modelIds), JSON.stringify(results), now);

  res.json({
    id: compId,
    prompt: prompt.trim(),
    results,
    created_at: now,
  });
});

app.patch('/api/compare/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const { winnerModelId, winnerCategory } = req.body as { winnerModelId?: string; winnerCategory?: string };
  db.prepare('UPDATE comparisons SET winner_model_id = ?, winner_category = ? WHERE id = ? AND user_id = ?').run(
    winnerModelId || null,
    winnerCategory || 'Best overall',
    req.params.id,
    req.user!.id
  );
  res.json({ ok: true });
});

// ---------- Image & Video Studio (Strict Zero-Cost Honesty) ----------
app.post('/api/images/generate', requireAuth, (req: AuthenticatedRequest, res) => {
  const { prompt, modelId, aspectRatio, count, quality } = req.body as {
    prompt?: string;
    modelId?: string;
    aspectRatio?: string;
    count?: number;
    quality?: string;
  };
  const jobId = generateId('imgjob');
  const budget = getBudgetConfig();

  const message =
    budget.zeroCostMode && !budget.allowPaidCalls
      ? 'Image generation models (Nano Banana 2.1, Gemini Flash Image) require paid API billing and are locked in Zero-Cost Mode (NPR 0 launch guard). Use the interactive Photo Editor or Templates below, or enable paid billing in Admin Console.'
      : 'No free image generation endpoint is currently verified and enabled.';

  db.prepare(
    `INSERT INTO media_jobs (id, user_id, kind, prompt, model_id, params_json, status, error_message, created_at)
     VALUES (?, ?, 'image', ?, ?, ?, 'blocked_zero_cost', ?, ?)`
  ).run(
    jobId,
    req.user!.id,
    prompt || '',
    modelId || 'auto',
    JSON.stringify({ aspectRatio, count, quality }),
    message,
    new Date().toISOString()
  );

  res.status(402).json({
    jobId,
    zeroCostBlocked: true,
    error: message,
  });
});

app.post('/api/videos/generate', requireAuth, (req: AuthenticatedRequest, res) => {
  const { prompt, modelId, duration, resolution, aspectRatio, audio } = req.body as {
    prompt?: string;
    modelId?: string;
    duration?: string;
    resolution?: string;
    aspectRatio?: string;
    audio?: boolean;
  };
  const jobId = generateId('vidjob');
  const message =
    'Video generation is a paid feature (Veo / Omni Flash, Kling, Seedance). It is locked while Zero-Cost Mode is active. Upgrade or enable paid models in Admin Console when ready.';

  db.prepare(
    `INSERT INTO media_jobs (id, user_id, kind, prompt, model_id, params_json, status, error_message, created_at)
     VALUES (?, ?, 'video', ?, ?, ?, 'paid_feature_required', ?, ?)`
  ).run(
    jobId,
    req.user!.id,
    prompt || '',
    modelId || 'auto',
    JSON.stringify({ duration, resolution, aspectRatio, audio }),
    message,
    new Date().toISOString()
  );

  res.status(402).json({
    jobId,
    paidFeatureRequired: true,
    error: message,
  });
});

app.get('/api/media/jobs', requireAuth, (req: AuthenticatedRequest, res) => {
  const kind = req.query.kind ? String(req.query.kind) : null;
  const rows = kind
    ? db
        .prepare('SELECT * FROM media_jobs WHERE user_id = ? AND kind = ? ORDER BY created_at DESC LIMIT 20')
        .all(req.user!.id, kind)
    : db.prepare('SELECT * FROM media_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT 20').all(req.user!.id);
  res.json(rows);
});

// ---------- Slides Generator ----------
app.post('/api/slides/outline', requireAuth, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const { topic, slideCount = 6, mode = 'Professional', language = 'English' } = req.body as {
    topic?: string;
    slideCount?: number;
    mode?: 'Professional' | 'Standard';
    language?: string;
  };
  if (!topic || !topic.trim()) {
    res.status(400).json({ error: 'Presentation topic is required.' });
    return;
  }
  try {
    const outline = await generateSlidesOutline({
      userId: req.user!.id,
      topic: topic.trim(),
      slideCount: Math.min(Math.max(Number(slideCount) || 6, 3), 15),
      mode,
      language,
    });
    res.json(outline);
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Failed to generate outline.') });
  }
});

app.post('/api/slides/generate', requireAuth, rateLimit(15), async (req: AuthenticatedRequest, res) => {
  const { title, subtitle, outline, templateName = 'Atelier', language = 'English' } = req.body as {
    title?: string;
    subtitle?: string;
    outline?: Array<{ heading: string; bullets: string[]; layout: string }>;
    templateName?: string;
    language?: string;
  };
  if (!title || !Array.isArray(outline) || outline.length === 0) {
    res.status(400).json({ error: 'Presentation title and outline are required.' });
    return;
  }
  try {
    const deck = await generateSlidesDeck({
      userId: req.user!.id,
      title,
      subtitle: subtitle || '',
      outline,
      templateName,
      language,
    });
    res.json(deck);
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Failed to build slides.') });
  }
});

// ---------- Website Builder & Hosted Preview ----------
app.post('/api/websites/generate', requireAuth, rateLimit(15), async (req: AuthenticatedRequest, res) => {
  const { prompt } = req.body as { prompt?: string };
  if (!prompt || !prompt.trim()) {
    res.status(400).json({ error: 'Website description is required.' });
    return;
  }
  try {
    const bundle = await generateWebsiteBundle({
      userId: req.user!.id,
      prompt: prompt.trim(),
    });
    res.json(bundle);
  } catch (err) {
    res.status(502).json({ error: formatAiError(err, 'Failed to generate website.') });
  }
});

app.get('/api/websites/my', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT slug, title, html, css, js, created_at, updated_at FROM published_sites WHERE user_id = ? ORDER BY updated_at DESC')
    .all(req.user!.id);
  res.json(rows);
});

app.post('/api/websites/publish', requireAuth, (req: AuthenticatedRequest, res) => {
  const { title, html, css, js, slug: requestedSlug } = req.body as {
    title?: string;
    html?: string;
    css?: string;
    js?: string;
    slug?: string;
  };
  if (!title || !html) {
    res.status(400).json({ error: 'Title and HTML content are required.' });
    return;
  }
  const cleanBase = (requestedSlug || title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 32);
  const slug = `${cleanBase || 'aura-site'}-${generateId('s').slice(-6)}`;
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO published_sites (slug, user_id, title, html, css, js, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(slug, req.user!.id, title.trim(), html, css || '', js || '', now, now);

  res.status(201).json({
    slug,
    url: `/sites/${slug}`,
    title: title.trim(),
    hostedLocally: true,
    note: 'Published to this AURA AI Express server (/sites/' + slug + '). Configure an external CDN/hosting provider for custom domains.',
  });
});

app.get('/sites/:slug', (req, res) => {
  const site = db
    .prepare('SELECT title, html, css, js FROM published_sites WHERE slug = ?')
    .get(req.params.slug) as { title: string; html: string; css: string; js: string } | undefined;
  if (!site) {
    res.status(404).send('Site not found.');
    return;
  }
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self' 'unsafe-inline' data: https://fonts.googleapis.com https://fonts.gstatic.com;"
  );
  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${site.title.replace(/</g, '&lt;')}</title>
  <style>${site.css}</style>
</head>
<body>
${site.html}
<script>${site.js}</script>
</body>
</html>`);
});

// ---------- Projects & Files ----------
app.get('/api/projects', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM projects WHERE user_id = ? ORDER BY updated_at DESC')
    .all(req.user!.id);
  res.json(rows);
});

app.post('/api/projects', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, instructions = '', useAccountMemory = true } = req.body as {
    name?: string;
    instructions?: string;
    useAccountMemory?: boolean;
  };
  if (!name || !name.trim()) {
    res.status(400).json({ error: 'Project name is required.' });
    return;
  }
  const id = generateId('prj');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO projects (id, user_id, name, instructions, use_account_memory, archived, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(id, req.user!.id, name.trim(), instructions, useAccountMemory ? 1 : 0, now, now);
  res.status(201).json(db.prepare('SELECT * FROM projects WHERE id = ?').get(id));
});

app.patch('/api/projects/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, instructions, useAccountMemory, archived } = req.body as {
    name?: string;
    instructions?: string;
    useAccountMemory?: boolean;
    archived?: boolean;
  };
  const proj = db.prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?').get(req.params.id, req.user!.id);
  if (!proj) {
    res.status(404).json({ error: 'Project not found.' });
    return;
  }
  db.prepare(
    `UPDATE projects SET
      name = COALESCE(?, name),
      instructions = COALESCE(?, instructions),
      use_account_memory = COALESCE(?, use_account_memory),
      archived = COALESCE(?, archived),
      updated_at = ?
     WHERE id = ? AND user_id = ?`
  ).run(
    name?.trim() || null,
    instructions ?? null,
    useAccountMemory !== undefined ? (useAccountMemory ? 1 : 0) : null,
    archived !== undefined ? (archived ? 1 : 0) : null,
    new Date().toISOString(),
    req.params.id,
    req.user!.id
  );
  res.json(db.prepare('SELECT * FROM projects WHERE id = ?').get(req.params.id));
});

app.delete('/api/projects/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM projects WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  res.json({ ok: true });
});

app.get('/api/projects/:id/files', requireAuth, (req: AuthenticatedRequest, res) => {
  const files = db
    .prepare('SELECT id, project_id, name, mime_type, size_bytes, text_extract, created_at FROM project_files WHERE project_id = ? AND user_id = ? ORDER BY created_at DESC')
    .all(req.params.id, req.user!.id);
  res.json(files);
});

app.post('/api/projects/:id/files', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, mimeType, sizeBytes, textExtract = '', dataUrl = '' } = req.body as {
    name?: string;
    mimeType?: string;
    sizeBytes?: number;
    textExtract?: string;
    dataUrl?: string;
  };
  if (!name || !mimeType) {
    res.status(400).json({ error: 'File name and MIME type are required.' });
    return;
  }
  const proj = db.prepare('SELECT id FROM projects WHERE id = ? AND user_id = ?').get(req.params.id, req.user!.id);
  if (!proj) {
    res.status(404).json({ error: 'Project not found.' });
    return;
  }
  if ((sizeBytes || 0) > 10 * 1024 * 1024) {
    res.status(413).json({ error: 'File exceeds 10MB limit.' });
    return;
  }
  const id = generateId('pfile');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO project_files (id, project_id, user_id, name, mime_type, size_bytes, text_extract, data_url, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, req.params.id, req.user!.id, name, mimeType, sizeBytes || 0, textExtract.slice(0, 50000), dataUrl, now);
  db.prepare('UPDATE projects SET updated_at = ? WHERE id = ?').run(now, req.params.id);
  res.status(201).json(db.prepare('SELECT * FROM project_files WHERE id = ?').get(id));
});

app.delete('/api/projects/:id/files/:fileId', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM project_files WHERE id = ? AND project_id = ? AND user_id = ?').run(
    req.params.fileId,
    req.params.id,
    req.user!.id
  );
  res.json({ ok: true });
});

// ---------- Library ----------
app.get('/api/library', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM library_items WHERE user_id = ? ORDER BY updated_at DESC')
    .all(req.user!.id) as Array<Record<string, unknown>>;
  res.json(
    rows.map((r) => ({
      ...r,
      favourite: r.favourite === 1,
      content: JSON.parse(String(r.content_json || '{}')),
    }))
  );
});

app.post('/api/library', requireAuth, (req: AuthenticatedRequest, res) => {
  const { type, title, content = {}, previewUrl = '' } = req.body as {
    type?: string;
    title?: string;
    content?: unknown;
    previewUrl?: string;
  };
  if (!type || !title) {
    res.status(400).json({ error: 'Type and title are required.' });
    return;
  }
  const id = generateId('lib');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO library_items (id, user_id, type, title, content_json, preview_url, favourite, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(id, req.user!.id, type, title.trim(), JSON.stringify(content), previewUrl, now, now);
  const row = db.prepare('SELECT * FROM library_items WHERE id = ?').get(id) as Record<string, unknown>;
  res.status(201).json({ ...row, favourite: false, content });
});

app.patch('/api/library/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const { title, favourite } = req.body as { title?: string; favourite?: boolean };
  const row = db.prepare('SELECT * FROM library_items WHERE id = ? AND user_id = ?').get(req.params.id, req.user!.id);
  if (!row) {
    res.status(404).json({ error: 'Library item not found.' });
    return;
  }
  db.prepare(
    `UPDATE library_items SET
      title = COALESCE(?, title),
      favourite = COALESCE(?, favourite),
      updated_at = ?
     WHERE id = ? AND user_id = ?`
  ).run(
    title?.trim() || null,
    favourite !== undefined ? (favourite ? 1 : 0) : null,
    new Date().toISOString(),
    req.params.id,
    req.user!.id
  );
  res.json({ ok: true });
});

app.delete('/api/library/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM library_items WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  res.json({ ok: true });
});

// ---------- Custom Experts ----------
app.get('/api/experts', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = db
    .prepare('SELECT * FROM custom_experts WHERE user_id = ? ORDER BY updated_at DESC')
    .all(req.user!.id);
  res.json(rows);
});

app.post('/api/experts', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, category = 'Custom', description = '', instructions, modelId = 'auto', avatarColor = '#16A36A', avatarUrl = '' } =
    req.body as Record<string, string>;
  if (!name || !instructions) {
    res.status(400).json({ error: 'Expert name and instructions are required.' });
    return;
  }
  const id = generateId('exp');
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO custom_experts (id, user_id, name, category, description, instructions, model_id, avatar_color, avatar_url, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, req.user!.id, name.trim(), category, description.trim(), instructions.trim(), modelId, avatarColor, avatarUrl, now, now);
  res.status(201).json(db.prepare('SELECT * FROM custom_experts WHERE id = ?').get(id));
});

app.patch('/api/experts/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const { name, category, description, instructions, modelId, avatarColor, avatarUrl } = req.body as Record<string, string>;
  const existing = db.prepare('SELECT id FROM custom_experts WHERE id = ? AND user_id = ?').get(req.params.id, req.user!.id);
  if (!existing) {
    res.status(404).json({ error: 'Custom expert not found.' });
    return;
  }
  db.prepare(
    `UPDATE custom_experts SET
      name = COALESCE(?, name),
      category = COALESCE(?, category),
      description = COALESCE(?, description),
      instructions = COALESCE(?, instructions),
      model_id = COALESCE(?, model_id),
      avatar_color = COALESCE(?, avatar_color),
      avatar_url = COALESCE(?, avatar_url),
      updated_at = ?
     WHERE id = ? AND user_id = ?`
  ).run(
    name?.trim() || null,
    category || null,
    description ?? null,
    instructions?.trim() || null,
    modelId || null,
    avatarColor || null,
    avatarUrl ?? null,
    new Date().toISOString(),
    req.params.id,
    req.user!.id
  );
  res.json(db.prepare('SELECT * FROM custom_experts WHERE id = ?').get(req.params.id));
});

app.delete('/api/experts/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM custom_experts WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  res.json({ ok: true });
});

// ---------- Connected Accounts ----------
app.get('/api/connected-accounts', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json(db.prepare('SELECT * FROM connected_accounts WHERE user_id = ?').all(req.user!.id));
});

app.delete('/api/connected-accounts/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  db.prepare('DELETE FROM connected_accounts WHERE id = ? AND user_id = ?').run(req.params.id, req.user!.id);
  res.json({ ok: true });
});

// ---------- Global Search ----------
app.get('/api/search', requireAuth, (req: AuthenticatedRequest, res) => {
  const q = `%${String(req.query.q || '').trim()}%`;
  const uid = req.user!.id;
  const conversations = db
    .prepare('SELECT id, title, updated_at FROM conversations WHERE user_id = ? AND title LIKE ? ORDER BY updated_at DESC LIMIT 8')
    .all(uid, q);
  const projects = db
    .prepare('SELECT id, name, updated_at FROM projects WHERE user_id = ? AND name LIKE ? ORDER BY updated_at DESC LIMIT 8')
    .all(uid, q);
  const library = db
    .prepare('SELECT id, title, type, updated_at FROM library_items WHERE user_id = ? AND title LIKE ? ORDER BY updated_at DESC LIMIT 8')
    .all(uid, q);
  const models = db
    .prepare('SELECT id, display_name, provider, model_id, enabled FROM models WHERE display_name LIKE ? OR provider LIKE ? LIMIT 8')
    .all(q, q);
  const customExperts = db
    .prepare('SELECT id, name, category FROM custom_experts WHERE user_id = ? AND name LIKE ? LIMIT 8')
    .all(uid, q);

  res.json({ conversations, projects, library, models, customExperts });
});

// ---------- Admin Console (Role-Protected + First-Run Claim) ----------
app.get('/api/admin/status', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({
    isAdmin: req.user!.role === 'admin',
    ...getAdminClaimStatus(),
  });
});

app.post('/api/admin/claim', requireAuth, (req: AuthenticatedRequest, res) => {
  const { passcode } = req.body as { passcode?: string };
  if (!passcode || passcode.length < 6) {
    res.status(400).json({ error: 'Passcode must be at least 6 characters.' });
    return;
  }
  const status = getAdminClaimStatus();
  if (status.requiresSetup) {
    const hash = hashPassword(passcode);
    db.prepare(`INSERT OR REPLACE INTO app_config (key, value) VALUES ('admin_passcode_hash', ?)`).run(hash);
    db.prepare(`UPDATE users SET role = 'admin' WHERE id = ?`).run(req.user!.id);
    res.json({ ok: true, claimed: true, isAdmin: true });
    return;
  }
  if (!verifyAdminPasscode(passcode)) {
    res.status(403).json({ error: 'Invalid administrator passcode.' });
    return;
  }
  db.prepare(`UPDATE users SET role = 'admin' WHERE id = ?`).run(req.user!.id);
  res.json({ ok: true, isAdmin: true });
});

app.get('/api/admin/overview', requireAuth, requireAdmin, (_req: AuthenticatedRequest, res) => {
  const users = db
    .prepare(
      `SELECT id, name, email, role, status, plan, subscription_status, free_messages_allowed, free_messages_used, token_allowance, tokens_used, created_at
       FROM users ORDER BY created_at DESC`
    )
    .all();
  const providers = db.prepare('SELECT * FROM providers ORDER BY priority ASC').all();
  const models = db.prepare('SELECT * FROM models ORDER BY priority ASC').all();
  const plans = (db.prepare('SELECT * FROM subscription_plans ORDER BY sort_order ASC').all() as PlanRecord[]).map((p) => ({
    ...p,
    active: p.active === 1,
    admin_configured: p.admin_configured === 1,
    model_entitlements: JSON.parse(p.model_entitlements_json || '[]'),
    features: JSON.parse(p.features_json || '[]'),
  }));
  const promotions = (db.prepare('SELECT * FROM promotions ORDER BY created_at DESC').all() as Array<{
    eligible_plans_json: string;
    active: number;
  }>).map((p) => ({
    ...p,
    active: p.active === 1,
    eligible_plans: JSON.parse(p.eligible_plans_json || '[]'),
  }));
  const subscriptions = db
    .prepare(
      `SELECT s.*, u.email as user_email, u.name as user_name
       FROM subscriptions s LEFT JOIN users u ON u.id = s.user_id
       ORDER BY s.updated_at DESC LIMIT 60`
    )
    .all();
  const payments = db
    .prepare(
      `SELECT p.*, u.email as user_email, u.name as user_name
       FROM payments p LEFT JOIN users u ON u.id = p.user_id
       ORDER BY p.created_at DESC LIMIT 60`
    )
    .all();
  const usageStats = db
    .prepare(
      `SELECT COUNT(*) as totalCalls,
              COALESCE(SUM(COALESCE(total_tokens, COALESCE(tokens_in, 0) + COALESCE(tokens_out, 0))), 0) as totalTokens,
              COALESCE(SUM(reported_cost), 0) as totalCost,
              SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END) as errorCount,
              SUM(CASE WHEN message_counted = 1 THEN 1 ELSE 0 END) as totalCountedMessages
       FROM usage_logs`
    )
    .get();
  const planUsageBreakdown = db
    .prepare(
      `SELECT u.plan, COUNT(DISTINCT u.id) as users,
              COALESCE(SUM(u.free_messages_used), 0) as messagesUsed,
              COALESCE(SUM(u.tokens_used), 0) as tokensUsed
       FROM users u GROUP BY u.plan`
    )
    .all();
  const modelUsageBreakdown = db
    .prepare(
      `SELECT model_id, provider, COUNT(*) as requests,
              COALESCE(SUM(COALESCE(total_tokens, 0)), 0) as total_tokens,
              COALESCE(SUM(reported_cost), 0) as reported_cost
       FROM usage_logs GROUP BY model_id, provider ORDER BY requests DESC`
    )
    .all();
  const convCount = db.prepare('SELECT COUNT(*) as c FROM conversations').get() as { c: number };
  const mediaCounts = db
    .prepare(`SELECT kind, COUNT(*) as c FROM media_jobs GROUP BY kind`)
    .all() as Array<{ kind: string; c: number }>;

  res.json({
    budget: getBudgetConfig(),
    stripeReadiness: getStripeReadiness(),
    users,
    providers,
    models,
    plans,
    promotions,
    subscriptions,
    payments,
    usageStats,
    planUsageBreakdown,
    modelUsageBreakdown,
    totalConversations: convCount.c,
    mediaCounts,
  });
});

app.get('/api/admin/users/:id/activity', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const user = db
    .prepare(
      `SELECT id, name, email, role, status, plan, subscription_status, free_messages_allowed, free_messages_used, token_allowance, tokens_used, created_at
       FROM users WHERE id = ?`
    )
    .get(req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  const usageLogs = db
    .prepare('SELECT * FROM usage_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 40')
    .all(req.params.id);
  const payments = db
    .prepare('SELECT * FROM payments WHERE user_id = ? ORDER BY created_at DESC LIMIT 20')
    .all(req.params.id);
  const subscriptions = db
    .prepare('SELECT * FROM subscriptions WHERE user_id = ? ORDER BY updated_at DESC LIMIT 10')
    .all(req.params.id);
  res.json({ user, usageLogs, payments, subscriptions });
});

app.patch('/api/admin/models/:id', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { enabled, premium, priority, max_output_tokens, cost_class, display_name, model_id, locked_reason } =
    req.body as Record<string, unknown>;
  db.prepare(
    `UPDATE models SET
      enabled = COALESCE(?, enabled),
      premium = COALESCE(?, premium),
      priority = COALESCE(?, priority),
      max_output_tokens = COALESCE(?, max_output_tokens),
      cost_class = COALESCE(?, cost_class),
      display_name = COALESCE(?, display_name),
      model_id = COALESCE(?, model_id),
      locked_reason = COALESCE(?, locked_reason)
     WHERE id = ?`
  ).run(
    enabled !== undefined ? (enabled ? 1 : 0) : null,
    premium !== undefined ? (premium ? 1 : 0) : null,
    priority !== undefined ? Number(priority) : null,
    max_output_tokens !== undefined ? Number(max_output_tokens) : null,
    cost_class ? String(cost_class) : null,
    display_name ? String(display_name) : null,
    model_id ? String(model_id) : null,
    locked_reason !== undefined ? String(locked_reason) : null,
    req.params.id
  );
  res.json(db.prepare('SELECT * FROM models WHERE id = ?').get(req.params.id));
});

app.post('/api/admin/models', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { provider, provider_key, gateway, display_name, model_id, api_type = 'chat', cost_class = 'free_candidate', description = '' } =
    req.body as Record<string, string>;
  if (!provider || !display_name || !model_id) {
    res.status(400).json({ error: 'Provider, display name, and exact model ID are required.' });
    return;
  }
  const id = generateId('mdl');
  db.prepare(
    `INSERT INTO models (id, provider, provider_key, gateway, display_name, model_id, api_type, cost_class, capabilities_json, categories_json, description, enabled, premium, priority)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, '["chat"]', '["Latest"]', ?, 0, 0, 50)`
  ).run(id, provider, provider_key || provider.toLowerCase(), gateway || 'openrouter', display_name, model_id, api_type, cost_class, description);
  res.status(201).json(db.prepare('SELECT * FROM models WHERE id = ?').get(id));
});

app.patch('/api/admin/providers/:id', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { enabled, priority } = req.body as { enabled?: boolean; priority?: number };
  db.prepare(
    `UPDATE providers SET enabled = COALESCE(?, enabled), priority = COALESCE(?, priority) WHERE id = ?`
  ).run(enabled !== undefined ? (enabled ? 1 : 0) : null, priority ?? null, req.params.id);
  res.json(db.prepare('SELECT * FROM providers WHERE id = ?').get(req.params.id));
});

app.post('/api/admin/plans', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const {
    id,
    name,
    description = '',
    currency = 'USD',
    billing_interval = 'monthly',
    monthly_price = null,
    yearly_price = null,
    message_limit = null,
    token_limit = null,
    model_entitlements = [],
    features = [],
    active = true,
  } = req.body as {
    id?: string;
    name?: string;
    description?: string;
    currency?: string;
    billing_interval?: string;
    monthly_price?: number | null;
    yearly_price?: number | null;
    message_limit?: number | null;
    token_limit?: number | null;
    model_entitlements?: string[];
    features?: string[];
    active?: boolean;
  };
  if (!name || !name.trim()) {
    res.status(400).json({ error: 'Plan name is required.' });
    return;
  }
  const cleanId = (id || name).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 40) || generateId('pln');
  const existing = db.prepare('SELECT id FROM subscription_plans WHERE id = ?').get(cleanId);
  if (existing) {
    res.status(409).json({ error: 'A plan with this ID already exists.' });
    return;
  }
  db.prepare(
    `INSERT INTO subscription_plans (
       id, name, description, currency, billing_interval, monthly_price, yearly_price,
       message_limit, token_limit, model_entitlements_json, features_json, active, sort_order, admin_configured
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 10, 1)`
  ).run(
    cleanId,
    name.trim(),
    description.trim(),
    currency.toUpperCase(),
    billing_interval,
    monthly_price,
    yearly_price,
    message_limit,
    token_limit,
    JSON.stringify(model_entitlements),
    JSON.stringify(features),
    active ? 1 : 0
  );
  res.status(201).json(db.prepare('SELECT * FROM subscription_plans WHERE id = ?').get(cleanId));
});

app.patch('/api/admin/plans/:id', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const {
    name,
    description,
    currency,
    billing_interval,
    monthly_price,
    yearly_price,
    message_limit,
    token_limit,
    model_entitlements,
    features,
    active,
  } = req.body as {
    name?: string;
    description?: string;
    currency?: string;
    billing_interval?: string;
    monthly_price?: number | null;
    yearly_price?: number | null;
    message_limit?: number | null;
    token_limit?: number | null;
    model_entitlements?: string[];
    features?: string[];
    active?: boolean;
  };
  const existing = db.prepare('SELECT * FROM subscription_plans WHERE id = ?').get(req.params.id) as PlanRecord | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Plan not found.' });
    return;
  }
  db.prepare(
    `UPDATE subscription_plans SET
      name = ?,
      description = ?,
      currency = ?,
      billing_interval = ?,
      monthly_price = ?,
      yearly_price = ?,
      message_limit = ?,
      token_limit = ?,
      model_entitlements_json = ?,
      features_json = ?,
      active = ?,
      admin_configured = 1
     WHERE id = ?`
  ).run(
    name !== undefined ? name.trim() : existing.name,
    description !== undefined ? description.trim() : existing.description,
    currency !== undefined ? currency.toUpperCase() : existing.currency,
    billing_interval !== undefined ? billing_interval : existing.billing_interval,
    monthly_price !== undefined ? monthly_price : existing.monthly_price,
    yearly_price !== undefined ? yearly_price : existing.yearly_price,
    message_limit !== undefined ? message_limit : existing.message_limit,
    token_limit !== undefined ? token_limit : existing.token_limit,
    model_entitlements !== undefined ? JSON.stringify(model_entitlements) : existing.model_entitlements_json,
    features !== undefined ? JSON.stringify(features) : existing.features_json,
    active !== undefined ? (active ? 1 : 0) : existing.active,
    req.params.id
  );
  res.json(db.prepare('SELECT * FROM subscription_plans WHERE id = ?').get(req.params.id));
});

app.post('/api/admin/promotions', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const {
    code,
    discount_type = 'percent',
    discount_amount,
    currency = 'USD',
    start_date = null,
    expires_date = null,
    usage_limit = null,
    eligible_plans = [],
    active = true,
  } = req.body as {
    code?: string;
    discount_type?: 'percent' | 'fixed';
    discount_amount?: number;
    currency?: string;
    start_date?: string | null;
    expires_date?: string | null;
    usage_limit?: number | null;
    eligible_plans?: string[];
    active?: boolean;
  };
  const cleanCode = (code || '').trim().toUpperCase();
  if (!cleanCode || !/^[A-Z0-9_\-]{3,32}$/.test(cleanCode)) {
    res.status(400).json({ error: 'Promotion code must be 3-32 alphanumeric characters.' });
    return;
  }
  if (typeof discount_amount !== 'number' || discount_amount <= 0) {
    res.status(400).json({ error: 'Discount amount must be greater than zero.' });
    return;
  }
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO promotions (
      code, discount_type, discount_amount, currency, start_date, expires_date,
      usage_limit, times_used, eligible_plans_json, active, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
     ON CONFLICT(code) DO UPDATE SET
      discount_type = excluded.discount_type,
      discount_amount = excluded.discount_amount,
      currency = excluded.currency,
      start_date = excluded.start_date,
      expires_date = excluded.expires_date,
      usage_limit = excluded.usage_limit,
      eligible_plans_json = excluded.eligible_plans_json,
      active = excluded.active`
  ).run(
    cleanCode,
    discount_type === 'fixed' ? 'fixed' : 'percent',
    discount_amount,
    currency.toUpperCase(),
    start_date || null,
    expires_date || null,
    usage_limit ?? null,
    JSON.stringify(eligible_plans),
    active ? 1 : 0,
    now
  );
  res.status(201).json(db.prepare('SELECT * FROM promotions WHERE code = ?').get(cleanCode));
});

app.patch('/api/admin/promotions/:code', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { active } = req.body as { active?: boolean };
  const cleanCode = req.params.code.trim().toUpperCase();
  db.prepare('UPDATE promotions SET active = ? WHERE code = ?').run(active ? 1 : 0, cleanCode);
  res.json(db.prepare('SELECT * FROM promotions WHERE code = ?').get(cleanCode));
});

app.patch('/api/admin/users/:id', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { status, plan, role, free_messages_allowed, token_allowance, subscription_status } = req.body as {
    status?: string;
    plan?: string;
    role?: string;
    free_messages_allowed?: number;
    token_allowance?: number | null;
    subscription_status?: string;
  };
  db.prepare(
    `UPDATE users SET
      status = COALESCE(?, status),
      plan = COALESCE(?, plan),
      role = COALESCE(?, role),
      free_messages_allowed = COALESCE(?, free_messages_allowed),
      token_allowance = COALESCE(?, token_allowance),
      subscription_status = COALESCE(?, subscription_status)
     WHERE id = ?`
  ).run(
    status || null,
    plan || null,
    role || null,
    free_messages_allowed ?? null,
    token_allowance ?? null,
    subscription_status || null,
    req.params.id
  );
  res.json({ ok: true });
});

app.patch('/api/admin/budget', requireAuth, requireAdmin, (req: AuthenticatedRequest, res) => {
  const { zeroCostMode, allowPaidCalls } = req.body as { zeroCostMode?: boolean; allowPaidCalls?: boolean };
  if (zeroCostMode !== undefined) {
    db.prepare(`INSERT OR REPLACE INTO app_config (key, value) VALUES ('zero_cost_mode', ?)`).run(
      zeroCostMode ? 'true' : 'false'
    );
  }
  if (allowPaidCalls !== undefined) {
    db.prepare(`INSERT OR REPLACE INTO app_config (key, value) VALUES ('allow_paid_calls', ?)`).run(
      allowPaidCalls ? 'true' : 'false'
    );
  }
  res.json(getBudgetConfig());
});

// ---------- Vite / Production Static Serving ----------
const HTML_SPA_ROUTES = new Set([
  '/dashboard.html',
  '/about.html',
  '/pricing.html',
  '/checkout.html',
  '/subscription.html',
  '/admin.html',
  '/login.html',
  '/signup.html',
  '/forgot-password.html',
  '/verify-email.html',
  '/privacy.html',
  '/terms.html',
  '/chat.html',
  '/profile.html',
  '/settings.html',
  '/history.html',
]);

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use((req, _res, next) => {
      const cleanPath = (req.url || '').split('?')[0].toLowerCase();
      if (HTML_SPA_ROUTES.has(cleanPath)) {
        req.url = '/index.html';
      }
      next();
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AURA AI server running on http://0.0.0.0:${PORT}`);
    if (getBudgetConfig().hasOpenRouterKey) {
      verifyOpenRouterCatalogue().catch((err) => {
        console.warn('OpenRouter startup verification skipped:', err instanceof Error ? err.message : err);
      });
    }
  });
}

startServer();
