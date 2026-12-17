import { readFileSync } from 'node:fs';
import type { Family, Use } from '../src/rules.ts';

export const FIXTURE = new URL('../fixtures/vulnerable-app/', import.meta.url).pathname;
export type Replacement = 'ML-KEM' | 'ML-DSA' | 'SLH-DSA' | 'SHA-2/3' | 'AES-256' | 'password-hash' | 'other';
export type Truth = { file: string; line: number; family: Family; use: Use | 'password'; expect: Replacement[]; hard?: boolean };
export const TRUTH: Truth[] = JSON.parse(readFileSync(`${FIXTURE}ground-truth.json`, 'utf8')).findings;
export const key = (x: { file: string; line: number; family: string }) => `${x.file}:${x.line}:${x.family}`;
