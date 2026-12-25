import type { IncomingMessage, ServerResponse } from 'node:http';

export type BotQuestEvent =
  | { type: 'caught'; bot: string; reason: string; mode: 'log' | 'protect'; ip: string }
  | { type: 'form'; bot: string; mode: 'log' | 'protect'; ip: string }
  | { type: 'level'; bot: string; level: number; ip: string };

export interface BotQuestStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: string | number, seconds: number): Promise<unknown>;
}

export interface DecoyContext {
  path: string;
  params: Record<string, string>;
  query: URLSearchParams;
  /** Repeatable random whole number from 0 up to, not including, max. */
  random(max: number): number;
  people(count: number): { id: number; name: string; email: string; role: string }[];
}

export interface BotQuestOptions {
  mode?: 'log' | 'protect';
  secret?: string;
  traps?: { disable?: string[]; add?: string[] };
  decoys?: Record<string, (ctx: DecoyContext) => unknown>;
  /** Private routes and how many different records one visitor may read in 10 minutes. */
  idLimits?: Record<string, number | { visitor: number; network?: number; total?: number }>;
  /** Login routes with a limit on failed POSTs per visitor and per IP. */
  loginPaths?: string[];
  /** Failed logins allowed in 10 minutes. Defaults: visitor 5, network 10, account 5. */
  loginTries?: { visitor?: number; network?: number; account?: number };
  store?: BotQuestStore;
  searchEngines?: boolean;
  resolver?: {
    reverse(ip: string): Promise<string[]>;
    lookup(name: string, options: { all: true }): Promise<{ address: string }[]>;
  };
  ip?: (req: any) => string;
  open?: string[];
  linkPath?: string;
  formField?: string;
  networkLimit?: number;
  jobSeconds?: number;
  allow?: (req: any) => boolean;
  key?: (req: any) => string;
  flagMinutes?: number;
  suspiciousLimit?: number;
  busyLimit?: number;
  delayMs?: number;
  maxDelayed?: number;
  maxVisitors?: number;
  onEvent?: (event: BotQuestEvent) => void;
  onError?: (error: unknown) => void;
}

export interface BotQuestStats {
  mode: 'log' | 'protect';
  requests: number;
  trapHits: number;
  formHits: number;
  denied: number;
  exposed: { route: string; records: number }[];
  reasons: Record<string, number>;
  quested: number;
  limited: number;
  traps: Record<string, number>;
  conflicts: string[];
  scoreboard: { id: string; level: number; wastedMs: number; requests: number; ip: string; userAgent: string }[];
}

export interface BotQuestMiddleware {
  (req: any, res: any, next: (err?: any) => void): void;
  stats(): BotQuestStats;
  report(options: { password: string }): (req: IncomingMessage, res: ServerResponse) => void;
  robots(): string;
  login(account: (req: any) => string | undefined): (req: any, res: any, next: (err?: any) => void) => void;
  sign(path: string, options?: { days?: number }): string;
  signed(): (req: any, res: any, next: (err?: any) => void) => void;
  owner(check: (req: any) => boolean | Promise<boolean>): (req: any, res: any, next: (err?: any) => void) => Promise<void>;
  link(req: any): string;
  field(): string;
  checkForm(): (req: any, res: any, next: (err?: any) => void) => void;
}

export function botquest(options?: BotQuestOptions): BotQuestMiddleware;
export function redisStore(client: any, options?: { prefix?: string }): BotQuestStore;
