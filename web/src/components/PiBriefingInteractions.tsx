import { Link } from 'react-router-dom';
import { IconArrowRight } from '@arco-design/web-react/icon';
import { FollowSuggestion } from './Followups';
import { interactionKeys, interactionKinds, interactionPath, type InteractionReview } from './piBriefingData';

type Props = { review: InteractionReview; observedAt: string; runID: string; expired: boolean; onOpen: () => void };
const count = (n: number) => n.toLocaleString('zh-CN');

export default function PiBriefingInteractions({ review, observedAt, runID, expired, onOpen }: Props) {
  const { activity, model_config: model } = review;
  const probes = activity?.probes;
  const pending = interactionKeys.some(key => review[key].configured > review[key].applied);
  const events = activity && interactionKeys.filter(key => {
    const c = activity[key];
    return c.model + c.fallback + c.local + c.unknown > 0;
  });
  const unconfigured = activity && interactionKeys.reduce((sum, key) => sum + activity[key].unconfigured, 0);
  const unknown = activity && interactionKeys.some(key => activity[key].unknown > 0);

  return <section className="pi-interactions">
    <h3>AI 交互核查 <small>仅在本地统计</small></h3>
    <table aria-label="交互能力部署">
      <thead><tr><th>交互类型</th><th>已配置</th><th>已生效</th><th>待核实</th></tr></thead>
      <tbody>{interactionKeys.map(key => {
        const { configured, applied } = review[key];
        return <tr key={key}>
          <th scope="row">{interactionKinds[key].label}</th>
          {configured ? <><td>{count(configured)}</td><td>{count(applied)}</td>
            <td>{applied < configured ? <strong>{count(configured - applied)}</strong> : 0}</td></>
            : <td colSpan={3}><small>未启用</small></td>}
        </tr>;
      })}</tbody>
    </table>
    <p>仅统计设为运行的实例。{review.chat.configured > 0 && '业务对话包含在动态业务交互中。'}{pending &&
      <Link to="/dashboard?check=coverage" onClick={onOpen}>核对节点能力、配置回执和心跳 <IconArrowRight /></Link>}</p>
    {model && <p>蜜罐专用模型（节点心跳，按实例）已配置 {count(model.configured)} · 未配置 {count(model.unconfigured)} · 配置无效 {count(model.invalid)} · 未核实 {count(model.unverified)}。配置状态不代表模型可用。</p>}
    <h4>近 24 小时全站交互事件</h4>
    {!activity || !events ? <p>事件统计暂不可用，请稍后刷新。</p>
      : !events.length ? <p>没有交互事件，无法判断模型是否参与响应。</p>
      : <>
        <table aria-label="交互响应来源">
          <thead><tr><th>查看事件</th><th>模型</th><th>回退</th><th>本地固定</th>{unknown && <th>未知</th>}</tr></thead>
          <tbody>{events.map(key => {
            const c = activity[key];
            return <tr key={key}>
              <th scope="row"><Link to={interactionPath(key, observedAt)} onClick={onOpen}>{interactionKinds[key].label} <IconArrowRight /></Link></th>
              <td>{count(c.model)}</td><td>{count(c.fallback)}</td><td>{count(c.local)}</td>
              {unknown && <td>{count(c.unknown)}</td>}
            </tr>;
          })}</tbody>
        </table>
        <p>{!!unconfigured && <>其中 {count(unconfigured)} 条因未配置模型而回退。</>}
          {events.some(key => activity[key].model) ? '历史响应不能证明模型当前可用。' : '未观测到模型响应，无法判断模型可用性。'}</p>
      </>}
    {probes && (probes.observed > 0 || probes.limited > 0 || probes.unknown > 0) && <>
      <h4><Link to={interactionPath('probes', observedAt)} onClick={onOpen}>查看探测记录 <IconArrowRight /></Link></h4>
      <p>仅观察 {count(probes.observed)} 条 · 首次限流 {count(probes.limited)} 条
        {probes.unknown > 0 && <> · 待核实 {count(probes.unknown)} 条</>}。每个窗口只记录首次限流。信号无法证明访问者使用了 AI。</p>
    </>}
    <div className="pi-follow-action">
      <Link to="/pots" onClick={onOpen}>查看蜜罐实例 <IconArrowRight /></Link>
      <FollowSuggestion topic="interaction" runID={runID} expired={expired} onNavigate={onOpen} />
    </div>
  </section>;
}
