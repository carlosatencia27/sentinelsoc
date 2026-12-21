import { useCallback, useEffect, useState } from "react";
import { ACTION_ES, Act, Alert, AlertDetail, api, Claim, fmt, LEVEL_ES, session, STATUS_ES, Summary } from "./api";

const LEVELS = ["critical", "high", "medium", "low"] as const;

function LevelBadge({ level }: { level: string }) {
  return <span className={`lvl lvl-${level}`}><i aria-hidden />{LEVEL_ES[level] ?? level}</span>;
}

function Login({ analyst, onChange }: { analyst: string; onChange: (n: string) => void }) {
  const [tok, setTok] = useState("");
  const [err, setErr] = useState("");
  if (analyst)
    return (
      <div className="login">Sesión: <b>{analyst}</b>
        <button className="ghost" onClick={() => { session.clear(); onChange(""); }}>Salir</button>
      </div>
    );
  return (
    <form className="login" onSubmit={async (e) => {
      e.preventDefault();
      session.set(tok);
      try { onChange((await api.whoami()).analyst); setErr(""); setTok(""); }
      catch (x) { session.clear(); setErr(String((x as Error).message)); }
    }}>
      <label>Token de analista <input type="password" value={tok} onChange={(e) => setTok(e.target.value)} autoComplete="off" /></label>
      <button disabled={!tok}>Entrar</button>
      {err && <span className="err">{err}</span>}
    </form>
  );
}

function Decide({ act, analyst, done }: { act: Act; analyst: string; done: () => void }) {
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  if (act.status !== "pending_approval") return <span className={`st st-${act.status}`}>{STATUS_ES[act.status] ?? act.status}</span>;
  if (!analyst) return <span className="muted">Entra con tu token para decidir</span>;
  const go = async (approve: boolean) => {
    try { await api.decide(act.id, approve, reason); setErr(""); done(); } catch (x) { setErr((x as Error).message); }
  };
  return (
    <div className="decide">
      <input placeholder="Motivo (obligatorio)" value={reason} onChange={(e) => setReason(e.target.value)} />
      <button disabled={!reason.trim()} onClick={() => go(true)}>Aprobar</button>
      <button className="ghost" disabled={!reason.trim()} onClick={() => go(false)}>Rechazar</button>
      {err && <span className="err">{err}</span>}
    </div>
  );
}

function AttackMatrix({ s }: { s: Summary }) {
  const max = Math.max(1, ...s.attack_matrix.flatMap((t) => t.techniques.map((x) => x.alerts ?? 0)));
  return (
    <section className="card">
      <h2>Cobertura MITRE ATT&CK de las alertas</h2>
      <div className="matrix">
        {s.attack_matrix.map((t) => (
          <div key={t.tactic} className="tactic">
            <h3>{t.name}</h3>
            {t.techniques.map((x) => {
              const step = Math.min(3, Math.floor(((x.alerts ?? 0) / max) * 3.999));
              return (
                <a key={x.id} className={`tech heat-${step}`} href={x.url} target="_blank" rel="noreferrer"
                   title={`${x.id} ${x.name}: ${x.alerts} alertas`}>
                  <b>{x.id}</b><span>{x.name}</span><em>{x.alerts} {x.alerts === 1 ? "alerta" : "alertas"}</em>
                </a>
              );
            })}
          </div>
        ))}
      </div>
    </section>
  );
}

function Cite({ c, onPick }: { c: Claim; onPick: (id: string) => void }) {
  return (
    <li>{c.text.split(/(`[^`]+`)/).map((p, i) => p.startsWith("`") ? <code key={i}>{p.slice(1, -1)}</code> : p)}{" "}
      {c.evidence.map((id) => <button key={id} className="cite" onClick={() => onPick(id)} title="Ver el evento citado">{id.slice(0, 6)}</button>)}
    </li>
  );
}

function Detail({ id, analyst, refresh }: { id: number; analyst: string; refresh: () => void }) {
  const [d, setD] = useState<AlertDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [hl, setHl] = useState("");
  const load = useCallback(() => api.alert(id).then(setD), [id]);
  useEffect(() => { setD(null); setHl(""); load(); }, [load]);
  if (!d) return <section className="card">Cargando…</section>;
  const inv = d.investigations[0];
  const pick = (eid: string) => { setHl(eid); document.getElementById(`ev-${eid}`)?.scrollIntoView({ block: "center", behavior: "smooth" }); };
  const after = () => { load(); refresh(); };
  return (
    <section className="card detail">
      <div className="row between">
        <h2><LevelBadge level={d.level} /> #{d.id} {d.title}</h2>
        <span className={`st st-${d.status}`}>{STATUS_ES[d.status] ?? d.status}</span>
      </div>
      <p className="muted">
        {fmt(d.first_seen)} → {fmt(d.last_seen)} · regla <code>{d.rule}</code>
        {d.merged_alerts.length > 0 && <> · absorbió {d.merged_alerts.length} alerta(s) previas</>}
      </p>
      <div className="chips">
        {d.techniques_detail.map((t) => <a key={t.id} className="chip" href={t.url} target="_blank" rel="noreferrer">{t.id} · {t.name}</a>)}
        {Object.entries(d.entities).flatMap(([k, vs]) => vs.map((v) => <span key={k + v} className="chip ent">{k}: {v}</span>))}
      </div>

      <h3>Respuesta (playbooks y propuestas)</h3>
      <div className="tbl-scroll">
        <table>
          <thead><tr><th>Acción</th><th>Objetivo</th><th>Propuesta por</th><th>Estado / decisión</th></tr></thead>
          <tbody>
            {d.actions.map((a) => (
              <tr key={a.id}>
                <td>{ACTION_ES[a.action] ?? a.action}{a.requires_approval && <span className="tag">requiere persona</span>}</td>
                <td><code>{a.target ?? "—"}</code></td>
                <td>{a.proposed_by}<div className="muted small">{a.note}</div></td>
                <td><Decide act={a} analyst={analyst} done={after} />
                  {a.decided_by && <div className="muted small">{a.decided_by}: {a.decision_reason}</div>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="row between">
        <h3>Asistente de investigación</h3>
        <button disabled={!analyst || busy} title={analyst ? "" : "Entra con tu token"} onClick={async () => {
          setBusy(true);
          try { await api.investigate(d.id); setErr(""); after(); } catch (x) { setErr((x as Error).message); }
          setBusy(false);
        }}>{busy ? "Investigando…" : "Investigar con el asistente"}</button>
      </div>
      {err && <p className="err">{err}</p>}
      {inv ? (
        <div className="assistant">
          <p className="muted small">
            Investigación #{inv.id} pedida por {inv.requested_by} · {inv.provider} ({inv.model}) · {inv.evidence_count} eventos de evidencia{inv.output.omitted_events ? ` (${inv.output.omitted_events} más no cupieron en el contexto del modelo)` : ""} ·
            prompt sha256 {inv.prompt_sha256.slice(0, 12)}… · {inv.rejected.length} afirmaciones descartadas por el validador
          </p>
          <h4>Qué pasó (cada frase cita sus eventos)</h4>
          <ul>{inv.output.summary.map((c, i) => <Cite key={i} c={c} onPick={pick} />)}</ul>
          <h4>Siguientes pasos sugeridos</h4>
          <ul>{inv.output.steps.map((c, i) => <Cite key={i} c={c} onPick={pick} />)}</ul>
          <p className="muted small">Las acciones que sugiere quedaron arriba como propuestas: ninguna se ejecuta sin que una persona la apruebe.</p>
          {inv.rejected.length > 0 && (
            <details><summary>Afirmaciones descartadas ({inv.rejected.length})</summary>
              <ul>{inv.rejected.map((r, i) => <li key={i}>{r.why}</li>)}</ul></details>
          )}
        </div>
      ) : <p className="muted">Aún no se ha pedido una investigación para esta alerta.</p>}

      <h3>Eventos ({d.events.length})</h3>
      <div className="log">
        {d.events.map((e) => (
          <div key={e.id} id={`ev-${e.id}`} className={hl === e.id ? "hl" : ""}><span className="eid">{e.id.slice(0, 6)}</span>{e.original}</div>
        ))}
      </div>

      <details>
        <summary>Bitácora de auditoría ({d.audit.length})</summary>
        <div className="tbl-scroll"><table>
          <thead><tr><th>Hora</th><th>Quién</th><th>Qué</th><th>Detalle</th></tr></thead>
          <tbody>{d.audit.map((x) => (
            <tr key={x.id}><td className="nowrap">{fmt(x.ts)}</td><td>{x.actor}</td><td>{x.kind}</td>
              <td className="small"><code>{JSON.stringify(x.detail).slice(0, 160)}</code></td></tr>
          ))}</tbody>
        </table></div>
      </details>
    </section>
  );
}

export default function App() {
  const [s, setS] = useState<Summary | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [pending, setPending] = useState<Act[]>([]);
  const [sel, setSel] = useState<number | null>(null);
  const [analyst, setAnalyst] = useState("");
  const [err, setErr] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [a, b, c] = await Promise.all([api.summary(), api.alerts(), api.pending()]);
      setS(a); setAlerts(b); setPending(c); setErr("");
      setSel((cur) => cur ?? b.find((x) => x.level === "critical")?.id ?? b[0]?.id ?? null);
    } catch (x) { setErr(`No se pudo leer la API: ${(x as Error).message}`); }
  }, []);
  useEffect(() => {
    refresh();
    if (session.get()) api.whoami().then((r) => setAnalyst(r.analyst)).catch(() => session.clear());
    const t = setInterval(refresh, 15000);
    return () => clearInterval(t);
  }, [refresh]);

  const open = alerts.filter((a) => !["closed", "false_positive"].includes(a.status));
  return (
    <main className="page">
      <header className="row between">
        <div>
          <h1>SentinelSOC</h1>
          <p className="muted">SOC de <b>Acme Andina</b> · los datos son sintéticos, generados por el laboratorio</p>
        </div>
        <Login analyst={analyst} onChange={setAnalyst} />
      </header>
      {err && <p className="err">{err}</p>}
      {s && (
        <section className="tiles">
          <div className="tile"><span>Eventos ingeridos</span><b>{s.events.toLocaleString("es-CO")}</b>
            <small>{Object.entries(s.events_by_dataset).map(([k, v]) => `${k}: ${v}`).join(" · ")}</small></div>
          <div className="tile"><span>Alertas abiertas</span><b>{open.length}</b>
            <small>{LEVELS.filter((l) => s.alerts_by_level[l]).map((l) => `${LEVEL_ES[l]}: ${s.alerts_by_level[l]}`).join(" · ")}</small></div>
          <div className="tile"><span>Esperando aprobación humana</span><b>{s.pending_approvals}</b><small>acciones de alto impacto</small></div>
          <div className="tile"><span>Contención activa</span><b>{s.blocked_ips.length + s.disabled_users.length}</b>
            <small>{s.blocked_ips.length} IP bloqueadas · {s.disabled_users.length} cuentas deshabilitadas</small></div>
        </section>
      )}

      <div className="cols">
        <section className="card">
          <h2>Alertas</h2>
          <div className="tbl-scroll"><table className="clickable">
            <thead><tr><th>Nivel</th><th>Alerta</th><th>Entidad</th><th>Eventos</th><th>Estado</th><th>Inicio</th></tr></thead>
            <tbody>{alerts.map((a) => (
              <tr key={a.id} className={sel === a.id ? "sel" : ""} onClick={() => setSel(a.id)}>
                <td><LevelBadge level={a.level} /></td>
                <td>{a.title}{a.pending_actions ? <span className="tag">{a.pending_actions} por aprobar</span> : null}</td>
                <td className="nowrap"><code>{a.entities["source.ip"]?.[0] ?? a.entities["user.name"]?.[0] ?? "—"}</code></td>
                <td className="num">{a.events}</td>
                <td className="nowrap">{STATUS_ES[a.status] ?? a.status}</td>
                <td className="nowrap">{fmt(a.first_seen)}</td>
              </tr>
            ))}</tbody>
          </table></div>
        </section>
        <section className="card">
          <h2>Cola de aprobación ({pending.length})</h2>
          {pending.length === 0 && <p className="muted">Nada pendiente.</p>}
          <ul className="queue">{pending.map((p) => (
            <li key={p.id}>
              <div><b>{ACTION_ES[p.action]}</b> <code>{p.target}</code> · alerta <button className="link" onClick={() => setSel(p.alert_id)}>#{p.alert_id}</button></div>
              <div className="muted small">{p.proposed_by}{p.note ? ` · ${p.note}` : ""}</div>
              <Decide act={p} analyst={analyst} done={refresh} />
            </li>
          ))}</ul>
        </section>
      </div>

      {s && s.attack_matrix.length > 0 && <AttackMatrix s={s} />}
      {sel !== null && <Detail id={sel} analyst={analyst} refresh={refresh} />}
    </main>
  );
}
