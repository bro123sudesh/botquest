import type { IncomingMessage, ServerResponse } from 'node:http';

export type BotQuestEvent =
  | { type: 'caught'; bot: string; reason: string; mode: 'log' | 'protect' }
  | { type: 'level'; bot: string; level: number };

export interface BotQuestOptions {
  mode?: 'log' | 'protect';
  secret?: string;
  traps?: { disable?: string[]; add?: string[] };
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
  quested: number;
  limited: number;
  traps: Record<string, number>;
  conflicts: string[];
  scoreboard: { id: string; level: number; wastedMs: number; requests: number; userAgent: string }[];
}

export interface BotQuestMiddleware {
  (req: any, res: any, next: (err?: any) => void): void;
  stats(): BotQuestStats;
  report(options: { password: string }): (req: IncomingMessage, res: ServerResponse) => void;
  robots(): string;
}

export function botquest(options?: BotQuestOptions): BotQuestMiddleware;
