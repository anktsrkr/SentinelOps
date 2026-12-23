import { env } from '../lib/env';
import type { SentinelOpsClient } from './client';
import { LiveSentinelOpsClient } from './liveClient';
import { MockSentinelOpsClient } from './mockClient';

export type { SentinelOpsClient, DecideApprovalInput, DecideApprovalResult } from './client';

export const apiClient: SentinelOpsClient =
  env.apiMode === 'live'
    ? new LiveSentinelOpsClient()
    : new MockSentinelOpsClient();
