import { Tooltip, Typography } from '@arco-design/web-react';
import { formatTime } from '../api';

type PotNode = {
  status?: string;
  capabilities?: string[];
  pot_revision?: number;
  pot_applied_revision?: number;
  pot_sync_status?: string;
  pot_sync_error?: string;
  pot_synced_at?: string;
};

// A receipt covers one node's complete target set, including an empty set.
export default function PotSync({ node, expanded = false, lastKnown = false }: { node?: PotNode; expanded?: boolean; lastKnown?: boolean }) {
  const target = node?.pot_revision;
  if (!target) return <Typography.Text type="secondary">配置版本未知</Typography.Text>;
  const applied = node.pot_applied_revision;
  const failed = node.pot_sync_status === 'error';
  const confirmed = node.pot_sync_status === 'synced' && applied === target;
  const legacy = Boolean(node.capabilities?.length && !node.capabilities.includes('control.pot_receipt'));
  const offline = node.status !== 'online' && node.status !== 'degraded';
  const version = `配置 v${target}`;
  let label = `${version} 待确认`;
  if (failed) label = `${version} 失败`;
  else if (legacy) label = '暂不支持回执';
  else if (confirmed) label = offline || lastKnown ? `上次确认 v${target}` : `${version} 已确认`;

  const detail = [
    `蜜罐目标 v${target}`,
    applied ? `最近确认 v${applied}` : '暂无成功回执',
    node.pot_synced_at && formatTime(node.pot_synced_at),
    legacy && '升级 Agent 后可核验配置',
    node.pot_sync_error && (failed ? node.pot_sync_error : `上次失败，${node.pot_sync_error}`),
  ].filter(Boolean).join(' · ');
  if (expanded) return <Typography.Text type={failed ? 'error' : 'secondary'}>{detail}</Typography.Text>;
  return <Tooltip content={detail}>
    <span tabIndex={0} aria-label={`${label}，${detail}`}>
      <Typography.Text type={failed ? 'error' : 'secondary'}>{label}</Typography.Text>
    </span>
  </Tooltip>;
}
