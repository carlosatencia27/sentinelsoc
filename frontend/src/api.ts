export type Level = "informational" | "low" | "medium" | "high" | "critical";
export interface Alert {
  id: number; rule: string; title: string; level: Level; status: string; techniques: string[];
  entities: Record<string, string[]>; first_seen: string; last_seen: string; parent_id: number | null;
  events?: number; pending_actions?: number;
}
export interface Ev { id: string; ts: string; dataset: string; action: string; outcome: string | null; source_ip: string | null; user: string | null; original: string }
export interface Act {
  id: number; alert_id: number; action: string; target: string | null; params: Record<string, unknown>;
  requires_approval: boolean; playbook: string; status: string; note: string; proposed_by: string;
  decided_by: string | null; decision_reason: string | null; created_at: string; executed_at: string | null;
  result: Record<string, unknown> | null;
}
export interface Claim { text: string; evidence: string[] }
export interface Investigation {
  id: number; requested_by: string; created_at: string; provider: string; model: string; evidence_count: number;
  prompt_sha256: string; output: { summary: Claim[]; steps: Claim[]; actions: (Claim & { action: string; target: string; reason: string })[]; omitted_events?: number };
  rejected: { kind?: string; why: string; item: unknown }[];
}
export interface Technique { id: string; name: string; tactic: string; url: string; alerts?: number }
export interface AuditRow { id: number; ts: string; actor: string; kind: string; detail: Record<string, unknown> }
export interface AlertDetail extends Omit<Alert, "events"> {
  techniques_detail: Technique[]; events: Ev[]; actions: Act[]; investigations: Investigation[]; audit: AuditRow[]; merged_alerts: Alert[];
}
export interface Summary {
  events: number; events_by_dataset: Record<string, number>; alerts_by_level: Record<string, number>;
  alerts_by_status: Record<string, number>; pending_approvals: number; tickets: number;
  blocked_ips: { ip: string; until: string; reason: string }[]; disabled_users: { user: string; reason: string }[];
  attack_matrix: { tactic: string; name: string; techniques: Technique[] }[];
}

const TOKEN_KEY = "sentinelsoc-analyst-token";
export const session = {
  get: () => sessionStorage.getItem(TOKEN_KEY) ?? "",
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

async function call<T>(path: string, init?: RequestInit & { auth?: boolean }): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (init?.auth) headers.Authorization = `Bearer ${session.get()}`;
  const r = await fetch(path, { ...init, headers });
  if (!r.ok) {
    let msg = `${r.status}`;
    try { msg = (await r.json()).detail ?? msg; } catch { /* sin cuerpo */ }
    throw new Error(String(msg));
  }
  return r.json() as Promise<T>;
}

export const api = {
  summary: () => call<Summary>("/api/summary"),
  alerts: () => call<Alert[]>("/api/alerts"),
  alert: (id: number) => call<AlertDetail>(`/api/alerts/${id}`),
  pending: () => call<Act[]>("/api/actions?status=pending_approval"),
  whoami: () => call<{ analyst: string }>("/api/whoami", { auth: true }),
  decide: (id: number, approve: boolean, reason: string) =>
    call<Act>(`/api/actions/${id}/decision`, { method: "POST", auth: true, body: JSON.stringify({ approve, reason }) }),
  investigate: (id: number) => call<Investigation>(`/api/alerts/${id}/investigate`, { method: "POST", auth: true }),
  setStatus: (id: number, status: string, reason: string) =>
    call<Alert>(`/api/alerts/${id}/status`, { method: "POST", auth: true, body: JSON.stringify({ status, reason }) }),
};

export const LEVEL_ES: Record<string, string> = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", informational: "Info" };
export const ACTION_ES: Record<string, string> = {
  enrich_ip: "Enriquecer IP", create_ticket: "Crear ticket", notify: "Notificar", block_ip: "Bloquear IP", disable_user: "Deshabilitar usuario",
};
export const STATUS_ES: Record<string, string> = {
  pending_approval: "Esperando aprobación", executed: "Ejecutada", rejected: "Rechazada", blocked_by_guardrail: "Frenada por regla",
  failed: "Falló", reverted: "Revertida", expired: "Vencida", approved: "Aprobada",
  new: "Nueva", investigating: "En investigación", true_positive: "Confirmada", false_positive: "Falso positivo", closed: "Cerrada", merged: "Fusionada",
};
export const fmt = (iso: string) =>
  new Date(iso).toLocaleString("es-CO", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "UTC" }) + " UTC";
