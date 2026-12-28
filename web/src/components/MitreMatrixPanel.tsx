import { useMemo, useState } from 'react';
import { Alert, Button, Empty, Input, Space, Spin, Switch, Tooltip, Typography } from '@arco-design/web-react';
import { IconArrowRight, IconRefresh, IconSearch } from '@arco-design/web-react/icon';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api } from '../api';
import type { MitreMatrixResponse, MitreTechniqueItem } from '../evolution';
import './mitre-matrix.css';

function techniqueHeatLevel(tech: MitreTechniqueItem): 0 | 1 | 2 | 3 | 4 {
  const hits = Number(tech.episode_hits || 0) + Number(tech.dossier_hits || 0);
  if (hits === 0) return Number(tech.rule_count || 0) > 0 ? 1 : 0;
  if (Number(tech.dossier_hits || 0) >= 2 || hits >= 8) return 4;
  if (Number(tech.dossier_hits || 0) >= 1 || hits >= 3) return 3;
  return 2;
}

function isTechniqueCoveredOrHit(tech: MitreTechniqueItem): boolean {
  return Number(tech.rule_count || 0) > 0 || Number(tech.episode_hits || 0) > 0 || Number(tech.dossier_hits || 0) > 0;
}

export default function MitreMatrixPanel() {
  const navigate = useNavigate();
  const [onlyCoveredOrHit, setOnlyCoveredOrHit] = useState(false);
  const [keyword, setKeyword] = useState('');

  const query = useQuery<MitreMatrixResponse>({
    queryKey: ['mitre', 'matrix'],
    queryFn: ({ signal }) => api.get('/mitre/matrix', { signal }),
    staleTime: 30_000,
  });

  const sortedTactics = useMemo(() => {
    const raw = Array.isArray(query.data?.tactics) ? query.data.tactics : [];
    return [...raw].sort((a, b) => Number(a.order || 0) - Number(b.order || 0));
  }, [query.data]);

  const stats = useMemo(() => {
    let activeTactics = 0;
    let episodeTechs = 0;
    let episodeTotal = 0;
    let dossierTechs = 0;
    let dossierTotal = 0;
    let computedCovered = 0;
    let computedTotal = 0;
    for (const tactic of sortedTactics) {
      let tacticCovered = false;
      for (const tech of tactic.techniques || []) {
        computedTotal += 1;
        if (isTechniqueCoveredOrHit(tech)) {
          computedCovered += 1;
          tacticCovered = true;
        }
        if (Number(tech.episode_hits || 0) > 0) {
          episodeTechs += 1;
          episodeTotal += Number(tech.episode_hits || 0);
        }
        if (Number(tech.dossier_hits || 0) > 0) {
          dossierTechs += 1;
          dossierTotal += Number(tech.dossier_hits || 0);
        }
      }
      if (tacticCovered) activeTactics += 1;
    }
    const totalTech = query.data?.total_techniques ?? computedTotal;
    const coveredTech = query.data?.covered_techniques ?? computedCovered;
    return {
      tacticCount: sortedTactics.length,
      activeTactics,
      totalTech,
      coveredTech,
      episodeTechs,
      episodeTotal,
      dossierTechs,
      dossierTotal,
    };
  }, [query.data, sortedTactics]);

  const filteredColumns = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return sortedTactics
      .map((tactic) => {
        const allTechs = Array.isArray(tactic.techniques) ? tactic.techniques : [];
        const coveredInTactic = allTechs.filter(isTechniqueCoveredOrHit).length;
        const visibleTechs = allTechs.filter((tech) => {
          if (onlyCoveredOrHit && !isTechniqueCoveredOrHit(tech)) return false;
          if (!q) return true;
          return (
            tech.id.toLowerCase().includes(q)
            || tech.name_zh.toLowerCase().includes(q)
            || tech.name_en.toLowerCase().includes(q)
            || tactic.id.toLowerCase().includes(q)
            || tactic.name_zh.toLowerCase().includes(q)
          );
        });
        return { tactic, allCount: allTechs.length, coveredInTactic, visibleTechs };
      })
      .filter((col) => (!onlyCoveredOrHit && !q) || col.visibleTechs.length > 0);
  }, [sortedTactics, onlyCoveredOrHit, keyword]);

  const coveragePct = stats.totalTech > 0 ? Math.round((stats.coveredTech / stats.totalTech) * 100) : 0;

  return (
    <div className="mitre-matrix-panel">
      <div className="command-kpi-strip mitre-kpi-strip">
        <div className="command-kpi-card">
          <span>ATT&amp;CK 战术阶段</span>
          <strong>{query.isError ? '—' : query.isPending ? '…' : stats.tacticCount}</strong>
          <small>{query.isSuccess ? `已覆盖或命中 ${stats.activeTactics} 个战术阶段` : 'Enterprise v15 战术分类'}</small>
        </div>
        <div className="command-kpi-card is-ok">
          <span>已覆盖技术</span>
          <strong>{query.isError ? '—' : query.isPending ? '…' : `${stats.coveredTech} / ${stats.totalTech}`}</strong>
          <small>{query.isSuccess ? `覆盖率 ${coveragePct}% · 点击卡片筛选规则` : '正在读取矩阵'}</small>
        </div>
        <div className={`command-kpi-card${stats.episodeTechs > 0 ? ' is-warn' : ''}`}>
          <span>攻击事件命中技术</span>
          <strong>{query.isError ? '—' : query.isPending ? '…' : stats.episodeTechs}</strong>
          <small>{query.isSuccess ? `累计命中 ${stats.episodeTotal.toLocaleString('zh-CN')} 次` : '来自攻击事件统计'}</small>
        </div>
        <div className={`command-kpi-card${stats.dossierTechs > 0 ? ' is-alert' : ''}`}>
          <span>攻击者画像命中技术</span>
          <strong>{query.isError ? '—' : query.isPending ? '…' : stats.dossierTechs}</strong>
          <small>{query.isSuccess ? `累计关联 ${stats.dossierTotal.toLocaleString('zh-CN')} 次` : '来自攻击者画像统计'}</small>
        </div>
      </div>

      <div className="mitre-toolbar">
        <Space wrap size={12}>
          <Input
            allowClear
            prefix={<IconSearch />}
            placeholder="筛选技术编号或名称，如 T1190 / Web Shell"
            style={{ width: 280 }}
            value={keyword}
            onChange={setKeyword}
          />
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 13 }}>
            <Switch size="small" checked={onlyCoveredOrHit} onChange={setOnlyCoveredOrHit} aria-label="仅看已命中/已覆盖" />
            <span>仅看已命中/已覆盖</span>
          </label>
        </Space>
        <div className="mitre-legend" aria-label="热力图图例">
          <span className="mitre-legend-item"><i className="mitre-legend-swatch" />未覆盖</span>
          <span className="mitre-legend-item"><i className="mitre-legend-swatch heat-1" />规则覆盖</span>
          <span className="mitre-legend-item"><i className="mitre-legend-swatch heat-2" />低频命中</span>
          <span className="mitre-legend-item"><i className="mitre-legend-swatch heat-3" />中频命中</span>
          <span className="mitre-legend-item"><i className="mitre-legend-swatch heat-4" />重点关注</span>
          <Button size="small" icon={<IconRefresh />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
          <Button size="small" type="outline" onClick={() => navigate('/detection-rules')}>
            规则库 <IconArrowRight />
          </Button>
        </div>
      </div>

      {query.isError ? (
        <Alert type="warning" content="ATT&CK 矩阵暂不可用，请稍后刷新重试。" />
      ) : query.isLoading ? (
        <div className="table-panel" style={{ padding: 48, textAlign: 'center' }}><Spin tip="正在加载 MITRE ATT&CK 矩阵…" /></div>
      ) : filteredColumns.length === 0 ? (
        <div className="table-panel" style={{ padding: 40 }}>
          <Empty description={onlyCoveredOrHit || keyword ? '当前筛选条件下暂无匹配技术' : '暂无矩阵数据'} />
        </div>
      ) : (
        <div className="mitre-board-scroll">
          <div className="mitre-board-grid" role="region" aria-label="MITRE ATT&CK Enterprise v15 矩阵">
            {filteredColumns.map(({ tactic, allCount, coveredInTactic, visibleTechs }) => (
              <section key={tactic.id} className="mitre-tactic-col" aria-label={`${tactic.id} ${tactic.name_zh}`}>
                <header className="mitre-tactic-head">
                  <div className="mitre-tactic-top">
                    <span className="mitre-tactic-id">{tactic.id}</span>
                    <span className="mitre-tactic-count">{coveredInTactic}/{allCount}</span>
                  </div>
                  <strong>{tactic.name_zh}</strong>
                  <small title={tactic.name_en}>{tactic.name_en}</small>
                </header>
                <div className="mitre-tech-list">
                  {visibleTechs.map((tech) => {
                    const heat = techniqueHeatLevel(tech);
                    const tip = (
                      <div style={{ fontSize: 12, lineHeight: 1.55 }}>
                        <div><strong>{tech.id}</strong> · {tech.name_zh}</div>
                        <div style={{ opacity: 0.8 }}>{tech.name_en}</div>
                        <div>规则：{tech.rule_count} 条 · 攻击事件：{tech.episode_hits} · 攻击者画像：{tech.dossier_hits}</div>
                        <div style={{ opacity: 0.8 }}>点击跳转检测规则过滤</div>
                      </div>
                    );
                    return (
                      <Tooltip key={tech.id} content={tip} position="top">
                        <button
                          type="button"
                          className={`mitre-tech-chip heat-${heat}${tech.is_sub ? ' is-sub' : ''}`}
                          onClick={() => navigate(`/detection-rules?mitre=${encodeURIComponent(tech.id)}`)}
                        >
                          <div className="mitre-tech-top">
                            <span className="mitre-tech-id">{tech.is_sub ? `↳ ${tech.id}` : tech.id}</span>
                          </div>
                          <span className="mitre-tech-name">{tech.name_zh}</span>
                          {(tech.rule_count > 0 || tech.episode_hits > 0 || tech.dossier_hits > 0) && (
                            <div className="mitre-tech-metrics">
                              {tech.rule_count > 0 && <span className="mitre-tech-pill is-rule">规则 {tech.rule_count}</span>}
                              {tech.episode_hits > 0 && <span className="mitre-tech-pill is-episode">事件 {tech.episode_hits}</span>}
                              {tech.dossier_hits > 0 && <span className="mitre-tech-pill is-dossier">画像 {tech.dossier_hits}</span>}
                            </div>
                          )}
                        </button>
                      </Tooltip>
                    );
                  })}
                </div>
              </section>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
