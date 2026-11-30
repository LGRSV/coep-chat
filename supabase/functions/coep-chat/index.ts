// Chat do COEP: cada perfil usa a PROPRIA chave da Anthropic (cifrada aqui, nunca vai ao navegador).
// Login proprio (usuario + senha PBKDF2), sessao por token aleatorio (so o hash fica no banco).
// Tabelas coep_* sem politicas de RLS: so esta funcao (service role) le e grava.
import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import Anthropic from "npm:@anthropic-ai/sdk@1.14.0";

const ORIGENS = new Set(["https://lgrsv.github.io", "http://localhost:8765", "http://127.0.0.1:8765"]);
const env = (k: string) => (Deno.env.get(k) || "").trim();
let secretKeys: Record<string, string> = {};
try { secretKeys = JSON.parse(env("SUPABASE_SECRET_KEYS") || "{}"); } catch { secretKeys = {}; }
const SERVICE = secretKeys.default || env("SUPABASE_SERVICE_ROLE_KEY");
const db = createClient(env("SUPABASE_URL"), SERVICE, { auth: { persistSession: false, autoRefreshToken: false } });

export const MODELOS: Record<string, { nome: string; entrada: number; saida: number; fallback: boolean }> = {
  "claude-opus-5-5": { nome: "Claude Opus 5.5", entrada: 4, saida: 20, fallback: true },
  "claude-sonnet-5-5": { nome: "Claude Sonnet 5.5", entrada: 2, saida: 10, fallback: true },
  "claude-haiku-5-5": { nome: "Claude Haiku 5.5", entrada: 0.1, saida: 0.5, fallback: false },
};
const MODELO_PADRAO = "claude-opus-5-5";
const SESSAO_DIAS = 30;
const MAX_CORPO = 14_000_000;      // bytes do pedido (anexos em base64)
const MAX_ANEXOS = 10_000_000;     // soma dos anexos em base64 por mensagem
const MAX_TEXTO = 100_000;         // caracteres do texto de uma mensagem
const MAX_TOKENS = 16_000;
const TIPOS = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf", "text/plain"]);

const SISTEMA = `Você é o Claude, assistente de IA criado pela Anthropic, aqui usado pela equipe do COEP.
Responda em português do Brasil, a não ser que a pessoa escreva em outra língua. Seja direto e útil.
Use Markdown quando ajudar (listas, tabelas, blocos de código). Quando não souber, diga que não sabe.`;

// ---------- utilidades ----------
const te = new TextEncoder();
const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const aleatorio = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", te.encode(s)));
const tokenUrl = () => b64(aleatorio(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function iguais(a: string, b: string) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function pbkdf2(senha: string, sal: Uint8Array, iter: number) {
  const k = await crypto.subtle.importKey("raw", te.encode(senha), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: sal, iterations: iter }, k, 256));
}
async function hashSenha(senha: string) {
  const sal = aleatorio(16), iter = 150_000;
  return `pbkdf2$${iter}$${b64(sal)}$${b64(await pbkdf2(senha, sal, iter))}`;
}
async function confereSenha(senha: string, guardado: string | null) {
  const p = (guardado || "").split("$");
  if (p.length !== 4 || p[0] !== "pbkdf2") return false;
  return iguais(b64(await pbkdf2(senha, unb64(p[2]), Number(p[1]))), p[3]);
}

// Chave AES-GCM para as chaves da Anthropic: segredo proprio (COEP_CHAVE_MESTRA) ou derivada da chave de servico.
let _aes: CryptoKey | null = null;
async function aes() {
  if (_aes) return _aes;
  const base = await crypto.subtle.importKey("raw", te.encode(env("COEP_CHAVE_MESTRA") || SERVICE), "HKDF", false, ["deriveKey"]);
  _aes = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: te.encode("coep-chat-v1"), info: te.encode("chave-anthropic") },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return _aes;
}
async function cifrar(txt: string) {
  const iv = aleatorio(12);
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aes(), te.encode(txt)));
  return `v1.${b64(iv)}.${b64(c)}`;
}
async function decifrar(s: string) {
  const [, iv, c] = s.split(".");
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, await aes(), unb64(c)));
}

function cabecalhos(origem: string, tipo = "application/json; charset=utf-8") {
  return {
    "Access-Control-Allow-Origin": ORIGENS.has(origem) ? origem : "https://lgrsv.github.io",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Type": tipo,
  };
}

type Usuario = { id: string; login: string; nome: string; admin: boolean; ativo: boolean; chave_cifrada: string | null; chave_fim: string | null; modelo_fixo: string | null };
class Erro extends Error { constructor(public codigo: string, public status = 400) { super(codigo); } }

const loginOk = (v: unknown) => typeof v === "string" && /^[a-z0-9._-]{3,32}$/.test(v.trim().toLowerCase());
const senhaOk = (v: unknown) => typeof v === "string" && v.length >= 8 && v.length <= 200;

async function criarSessao(usuarioId: string) {
  const token = tokenUrl();
  const expira = new Date(Date.now() + SESSAO_DIAS * 86_400_000).toISOString();
  const { error } = await db.from("coep_sessoes").insert({ token_hash: await sha256(token), usuario_id: usuarioId, expira_em: expira });
  if (error) throw new Erro("indisponivel", 503);
  await db.from("coep_usuarios").update({ ultimo_acesso: new Date().toISOString(), falhas: 0, bloqueado_ate: null }).eq("id", usuarioId);
  return token;
}

async function sessao(req: Request): Promise<Usuario> {
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  if (!token || token.length > 100) throw new Erro("sessao", 401);
  const { data: s } = await db.from("coep_sessoes").select("usuario_id, expira_em").eq("token_hash", await sha256(token)).maybeSingle();
  if (!s || Date.parse(s.expira_em) < Date.now()) throw new Erro("sessao", 401);
  const { data: u } = await db.from("coep_usuarios").select("id, login, nome, admin, ativo, chave_cifrada, chave_fim, modelo_fixo").eq("id", s.usuario_id).maybeSingle();
  if (!u || !u.ativo) throw new Erro("sessao", 401);
  return u as Usuario;
}

const perfil = (u: Usuario) => ({ id: u.id, login: u.login, nome: u.nome, admin: u.admin, tem_chave: !!u.chave_cifrada, chave_fim: u.chave_fim });

async function testarChave(chave: string) {
  if (!/^sk-ant-[A-Za-z0-9_-]{20,300}$/.test(chave)) throw new Erro("chave_formato");
  try {
    await new Anthropic({ apiKey: chave, maxRetries: 1, timeout: 15_000 }).models.retrieve("claude-haiku-5-5");
  } catch (e) {
    if (e instanceof Anthropic.AuthenticationError || e instanceof Anthropic.PermissionDeniedError) throw new Erro("chave_invalida");
    if (!(e instanceof Anthropic.NotFoundError)) throw new Erro("chave_nao_testada", 502);
  }
}
async function gravarChave(usuarioId: string, chave: string) {
  chave = chave.trim();
  await testarChave(chave);
  const { error } = await db.from("coep_usuarios").update({ chave_cifrada: await cifrar(chave), chave_fim: chave.slice(-4) }).eq("id", usuarioId);
  if (error) throw new Erro("indisponivel", 503);
}

function codigoConvite() {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const b = aleatorio(10);
  const s = [...b].map((x) => abc[x % abc.length]).join("");
  return `${s.slice(0, 5)}-${s.slice(5)}`;
}
async function novoConvite(usuarioId: string) {
  const codigo = codigoConvite();
  const { error } = await db.from("coep_usuarios").update({
    convite_hash: await sha256(codigo), convite_expira: new Date(Date.now() + 7 * 86_400_000).toISOString(),
  }).eq("id", usuarioId);
  if (error) throw new Erro("indisponivel", 503);
  return codigo;
}

function inicioMes() {
  const brt = new Date(Date.now() - 3 * 3_600_000);
  return new Date(Date.UTC(brt.getUTCFullYear(), brt.getUTCMonth(), 1) + 3 * 3_600_000).toISOString();
}
const custo = (m: string, i: number, o: number) => { const p = MODELOS[m]; return p ? (i * p.entrada + o * p.saida) / 1e6 : 0; };

async function usoMes(usuarioIds: string[]) {
  const r: Record<string, { mensagens: number; tokens_in: number; tokens_out: number; usd: number }> = {};
  for (const id of usuarioIds) r[id] = { mensagens: 0, tokens_in: 0, tokens_out: 0, usd: 0 };
  if (!usuarioIds.length) return r;
  const { data: convs } = await db.from("coep_conversas").select("id, usuario_id").in("usuario_id", usuarioIds);
  const dono = Object.fromEntries((convs || []).map((c) => [c.id, c.usuario_id]));
  const ids = Object.keys(dono);
  for (let i = 0; i < ids.length; i += 200) {
    const { data } = await db.from("coep_mensagens").select("conversa_id, modelo, tokens_in, tokens_out")
      .in("conversa_id", ids.slice(i, i + 200)).eq("papel", "assistant").gte("criada_em", inicioMes()).limit(10_000);
    for (const m of data || []) {
      const t = r[dono[m.conversa_id]];
      t.mensagens++; t.tokens_in += m.tokens_in; t.tokens_out += m.tokens_out; t.usd += custo(m.modelo || "", m.tokens_in, m.tokens_out);
    }
  }
  for (const v of Object.values(r)) v.usd = Math.round(v.usd * 10_000) / 10_000;
  return r;
}

async function minhaConversa(u: Usuario, id: unknown) {
  if (typeof id !== "string" || !/^[0-9a-f-]{36}$/.test(id)) throw new Erro("conversa");
  const { data } = await db.from("coep_conversas").select("id, titulo, modelo").eq("id", id).eq("usuario_id", u.id).maybeSingle();
  if (!data) throw new Erro("conversa", 404);
  return data;
}

// Mensagem do usuario: texto + anexos (imagem, PDF, texto) no formato da API.
function montarUsuario(texto: unknown, anexos: unknown) {
  const t = typeof texto === "string" ? texto.trim() : "";
  if (t.length > MAX_TEXTO) throw new Erro("texto_grande", 413);
  const blocos: Record<string, unknown>[] = [];
  let total = 0;
  for (const a of Array.isArray(anexos) ? anexos.slice(0, 10) : []) {
    const tipo = String(a?.tipo || ""), dados = String(a?.dados || ""), nome = String(a?.nome || "arquivo").slice(0, 120);
    if (!TIPOS.has(tipo) || !/^[A-Za-z0-9+/=]+$/.test(dados)) throw new Erro("anexo_tipo");
    total += dados.length;
    if (total > MAX_ANEXOS) throw new Erro("anexo_grande", 413);
    if (tipo.startsWith("image/")) blocos.push({ type: "image", source: { type: "base64", media_type: tipo, data: dados }, _nome: nome });
    else if (tipo === "application/pdf") blocos.push({ type: "document", source: { type: "base64", media_type: tipo, data: dados }, title: nome });
    else blocos.push({ type: "document", source: { type: "text", media_type: "text/plain", data: new TextDecoder().decode(unb64(dados)) }, title: nome });
  }
  if (!t && !blocos.length) throw new Erro("vazia");
  if (t) blocos.push({ type: "text", text: t });
  return blocos;
}
const paraApi = (blocos: Record<string, unknown>[]) => blocos.map(({ _nome, ...b }) => b);

// ---------- conversa com o Claude (streaming em linhas JSON) ----------
async function enviar(u: Usuario, body: Record<string, unknown>, origem: string) {
  if (!u.chave_cifrada) throw new Erro("sem_chave");
  const modelo = u.modelo_fixo && MODELOS[u.modelo_fixo] ? u.modelo_fixo : typeof body.modelo === "string" && MODELOS[body.modelo] ? body.modelo : MODELO_PADRAO;
  const blocos = montarUsuario(body.texto, body.anexos);
  let conversa: { id: string; titulo: string; modelo: string };
  if (body.conversa_id) {
    conversa = await minhaConversa(u, body.conversa_id);
    if (conversa.modelo !== modelo) await db.from("coep_conversas").update({ modelo }).eq("id", conversa.id);
  } else {
    const txt = blocos.find((b) => b.type === "text")?.text as string | undefined;
    const titulo = (txt || String(blocos[0]?.title || blocos[0]?._nome || "Arquivo")).replace(/\s+/g, " ").slice(0, 70);
    const { data, error } = await db.from("coep_conversas").insert({ usuario_id: u.id, titulo, modelo }).select("id, titulo, modelo").single();
    if (error || !data) throw new Erro("indisponivel", 503);
    conversa = data;
  }
  const { data: hist } = await db.from("coep_mensagens").select("papel, conteudo, status").eq("conversa_id", conversa.id).order("id");
  const mensagens: { role: "user" | "assistant"; content: unknown }[] = [];
  for (const m of hist || []) {
    const c = m.papel === "assistant" ? [{ type: "text", text: String(m.conteudo?.texto || "").trim() || "(sem resposta)" }] : paraApi(m.conteudo);
    const ult = mensagens[mensagens.length - 1];
    if (ult && ult.role === m.papel) (ult.content as unknown[]).push(...c);
    else mensagens.push({ role: m.papel, content: [...c] });
  }
  const ult = mensagens[mensagens.length - 1];
  if (ult && ult.role === "user") (ult.content as unknown[]).push(...paraApi(blocos));
  else mensagens.push({ role: "user", content: paraApi(blocos) });

  await db.from("coep_mensagens").insert({ conversa_id: conversa.id, papel: "user", conteudo: blocos });
  const { data: resp } = await db.from("coep_mensagens").insert({ conversa_id: conversa.id, papel: "assistant", conteudo: { texto: "" }, modelo, status: "andamento" }).select("id").single();
  await db.from("coep_conversas").update({ atualizada_em: new Date().toISOString() }).eq("id", conversa.id);

  const chave = await decifrar(u.chave_cifrada);
  const cliente = new Anthropic({ apiKey: chave, maxRetries: 2 });
  const hoje = new Date(Date.now() - 3 * 3_600_000).toISOString().slice(0, 10);
  const params: Record<string, unknown> = {
    model: modelo,
    max_tokens: MAX_TOKENS,
    system: `${SISTEMA}\nNome da pessoa: ${u.nome}. Data de hoje: ${hoje}.`,
    messages: mensagens,
    thinking: { type: "adaptive", display: "summarized" },
    cache_control: { type: "ephemeral" },
  };
  if (MODELOS[modelo].fallback) { params.betas = ["server-side-fallback-2026-07-01"]; params.fallbacks = "default"; }

  let texto = "", pensamento = "", fechado = false;
  const salvar = async (status: string, tin = 0, tout = 0, modeloFinal = modelo) => {
    if (resp) await db.from("coep_mensagens").update({ conteudo: { texto, pensamento: pensamento.slice(0, 20_000) }, status, tokens_in: tin, tokens_out: tout, modelo: modeloFinal }).eq("id", resp.id);
    await db.from("coep_conversas").update({ atualizada_em: new Date().toISOString() }).eq("id", conversa.id);
  };

  const corpo = new ReadableStream({
    async start(ctrl) {
      const manda = (o: Record<string, unknown>) => { if (!fechado) try { ctrl.enqueue(te.encode(JSON.stringify(o) + "\n")); } catch { fechado = true; } };
      manda({ t: "inicio", conversa_id: conversa.id, titulo: conversa.titulo, modelo });
      let ultimoSalvo = Date.now();
      try {
        const stream = cliente.beta.messages.stream(params as never);
        for await (const ev of stream as AsyncIterable<Record<string, any>>) {
          if (ev.type === "content_block_delta") {
            if (ev.delta?.type === "text_delta") { texto += ev.delta.text; manda({ t: "texto", d: ev.delta.text }); }
            else if (ev.delta?.type === "thinking_delta") { pensamento += ev.delta.thinking; manda({ t: "pensar", d: ev.delta.thinking }); }
          } else if (ev.type === "content_block_start" && ev.content_block?.type === "fallback") {
            manda({ t: "aviso", d: `O ${MODELOS[modelo].nome} recusou; outro modelo continuou a resposta.` });
          }
          if (Date.now() - ultimoSalvo > 5_000) { ultimoSalvo = Date.now(); await salvar("andamento"); }
        }
        const final = await stream.finalMessage() as Record<string, any>;
        const us = final.usage || {};
        const tin = (us.input_tokens || 0) + (us.cache_read_input_tokens || 0) + (us.cache_creation_input_tokens || 0);
        const tout = us.output_tokens || 0;
        const modeloFinal = String(final.model || modelo);
        let status = "ok";
        if (final.stop_reason === "refusal") { status = "recusa"; if (!texto) texto = "_O modelo recusou este pedido._"; }
        else if (final.stop_reason === "max_tokens") { status = "cortada"; }
        await salvar(status, tin, tout, modeloFinal);
        manda({ t: "fim", status, tokens_in: tin, tokens_out: tout, usd: custo(modeloFinal, us.input_tokens || 0, tout), modelo: modeloFinal });
      } catch (e) {
        let msg = "Falha ao falar com a Anthropic. Tente de novo.";
        if (e instanceof Anthropic.AuthenticationError) msg = "A chave de API deste perfil não é aceita pela Anthropic. Troque a chave nas configurações.";
        else if (e instanceof Anthropic.PermissionDeniedError) msg = "A chave de API não tem permissão para este modelo.";
        else if (e instanceof Anthropic.RateLimitError) msg = "Limite de uso da sua chave atingido. Espere um pouco e tente de novo.";
        else if (e instanceof Anthropic.BadRequestError) msg = /credit|billing|balance/i.test(String((e as Error).message)) ? "Sem créditos na conta da Anthropic desta chave." : "Pedido recusado pela API (anexo grande demais ou formato não aceito?).";
        else if (e instanceof Anthropic.APIStatusError && (e.status === 529 || e.status >= 500)) msg = "A Anthropic está sobrecarregada agora. Tente de novo em instantes.";
        console.error("coep-chat: anthropic", (e as { status?: number }).status || "", (e as Error).name);
        await salvar("erro");
        manda({ t: "erro", d: msg });
      }
      fechado = true;
      try { ctrl.close(); } catch { /* ja fechado */ }
    },
    cancel() { fechado = true; },
  });
  return new Response(corpo, { headers: cabecalhos(origem, "application/x-ndjson; charset=utf-8") });
}

// ---------- acoes ----------
async function acao(req: Request, body: Record<string, any>, origem: string): Promise<Response | Record<string, unknown>> {
  const a = String(body.acao || "");

  if (a === "entrar") {
    const login = String(body.login || "").trim().toLowerCase();
    if (!loginOk(login) || typeof body.senha !== "string") throw new Erro("credenciais", 401);
    const { data: u } = await db.from("coep_usuarios").select("id, senha_hash, ativo, falhas, bloqueado_ate").eq("login", login).maybeSingle();
    if (u?.bloqueado_ate && Date.parse(u.bloqueado_ate) > Date.now()) throw new Erro("bloqueado", 429);
    const ok = await confereSenha(body.senha, u?.senha_hash || "pbkdf2$150000$AAAAAAAAAAAAAAAAAAAAAA==$AAAA");
    if (!u || !ok || !u.ativo) {
      if (u) { const f = (u.falhas || 0) + 1; await db.from("coep_usuarios").update({ falhas: f, bloqueado_ate: f >= 5 ? new Date(Date.now() + 10 * 60_000).toISOString() : null }).eq("id", u.id); }
      throw new Erro("credenciais", 401);
    }
    return { ok: true, token: await criarSessao(u.id) };
  }

  if (a === "primeiro_acesso") {
    const login = String(body.login || "").trim().toLowerCase();
    const codigo = String(body.codigo || "").trim().toUpperCase();
    if (!loginOk(login) || !/^[A-Z0-9]{5}-[A-Z0-9]{5}$/.test(codigo)) throw new Erro("convite", 401);
    if (!senhaOk(body.senha)) throw new Erro("senha_fraca");
    const { data: u } = await db.from("coep_usuarios").select("id, convite_hash, convite_expira, ativo, falhas, bloqueado_ate").eq("login", login).maybeSingle();
    if (u?.bloqueado_ate && Date.parse(u.bloqueado_ate) > Date.now()) throw new Erro("bloqueado", 429);
    const ok = !!u?.convite_hash && iguais(await sha256(codigo), u.convite_hash) && Date.parse(u.convite_expira || "") > Date.now() && u.ativo;
    if (!u || !ok) {
      if (u) { const f = (u.falhas || 0) + 1; await db.from("coep_usuarios").update({ falhas: f, bloqueado_ate: f >= 5 ? new Date(Date.now() + 10 * 60_000).toISOString() : null }).eq("id", u.id); }
      throw new Erro("convite", 401);
    }
    await db.from("coep_sessoes").delete().eq("usuario_id", u.id);
    await db.from("coep_usuarios").update({ senha_hash: await hashSenha(body.senha), convite_hash: null, convite_expira: null }).eq("id", u.id);
    return { ok: true, token: await criarSessao(u.id) };
  }

  const u = await sessao(req);

  switch (a) {
    case "eu": {
      const uso = (await usoMes([u.id]))[u.id];
      const fixo = u.modelo_fixo && MODELOS[u.modelo_fixo] ? u.modelo_fixo : null;
      return { ok: true, perfil: perfil(u), uso, modelos: Object.entries(MODELOS).filter(([id]) => !fixo || id === fixo).map(([id, m]) => ({ id, nome: m.nome })), padrao: fixo || MODELO_PADRAO };
    }
    case "sair": {
      const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
      await db.from("coep_sessoes").delete().eq("token_hash", await sha256(token));
      return { ok: true };
    }
    case "trocar_senha": {
      const { data: x } = await db.from("coep_usuarios").select("senha_hash").eq("id", u.id).single();
      if (!(await confereSenha(String(body.atual || ""), x?.senha_hash))) throw new Erro("senha_atual", 401);
      if (!senhaOk(body.nova)) throw new Erro("senha_fraca");
      await db.from("coep_usuarios").update({ senha_hash: await hashSenha(body.nova) }).eq("id", u.id);
      return { ok: true };
    }
    case "minha_chave":
      await gravarChave(u.id, String(body.chave || ""));
      return { ok: true };
    case "conversas": {
      const { data } = await db.from("coep_conversas").select("id, titulo, modelo, atualizada_em").eq("usuario_id", u.id).order("atualizada_em", { ascending: false }).limit(300);
      return { ok: true, conversas: data || [] };
    }
    case "conversa": {
      const c = await minhaConversa(u, body.id);
      const { data } = await db.from("coep_mensagens").select("id, papel, conteudo, modelo, status, criada_em").eq("conversa_id", c.id).order("id");
      const msgs = (data || []).map((m) => m.papel === "assistant"
        ? { id: m.id, papel: m.papel, texto: m.conteudo?.texto || "", pensamento: m.conteudo?.pensamento || "", modelo: m.modelo, status: m.status }
        : { id: m.id, papel: m.papel, texto: (m.conteudo as any[]).filter((b) => b.type === "text").map((b) => b.text).join("\n"),
            anexos: (m.conteudo as any[]).filter((b) => b.type !== "text").map((b) => ({ nome: b.title || b._nome || "imagem", tipo: b.source?.media_type, dados: b.type === "image" ? b.source?.data : undefined })) });
      return { ok: true, conversa: c, mensagens: msgs };
    }
    case "renomear": {
      const c = await minhaConversa(u, body.id);
      const t = String(body.titulo || "").replace(/\s+/g, " ").trim().slice(0, 100);
      if (!t) throw new Erro("titulo");
      await db.from("coep_conversas").update({ titulo: t }).eq("id", c.id);
      return { ok: true };
    }
    case "apagar": {
      const c = await minhaConversa(u, body.id);
      await db.from("coep_conversas").delete().eq("id", c.id);
      return { ok: true };
    }
    case "enviar":
      return await enviar(u, body, origem);
  }

  if (!a.startsWith("admin_")) throw new Erro("acao");
  if (!u.admin) throw new Erro("proibido", 403);
  switch (a) {
    case "admin_listar": {
      const { data } = await db.from("coep_usuarios").select("id, login, nome, admin, ativo, chave_fim, chave_cifrada, senha_hash, convite_expira, ultimo_acesso, criado_em, modelo_fixo").order("nome");
      const lista = data || [];
      const uso = await usoMes(lista.map((x) => x.id));
      return { ok: true, usuarios: lista.map((x) => ({
        id: x.id, login: x.login, nome: x.nome, admin: x.admin, ativo: x.ativo, tem_chave: !!x.chave_cifrada, chave_fim: x.chave_fim,
        tem_senha: !!x.senha_hash, convite_expira: x.convite_expira, modelo_fixo: x.modelo_fixo, ultimo_acesso: x.ultimo_acesso, uso: uso[x.id],
      })) };
    }
    case "admin_criar": {
      const login = String(body.login || "").trim().toLowerCase();
      const nome = String(body.nome || "").replace(/\s+/g, " ").trim().slice(0, 80);
      if (!loginOk(login)) throw new Erro("login_formato");
      if (!nome) throw new Erro("nome");
      const modelo_fixo = typeof body.modelo_fixo === "string" && MODELOS[body.modelo_fixo] ? body.modelo_fixo : null;
      const { data, error } = await db.from("coep_usuarios").insert({ login, nome, modelo_fixo }).select("id").single();
      if (error) throw new Erro(error.code === "23505" ? "login_existe" : "indisponivel", error.code === "23505" ? 409 : 503);
      if (typeof body.chave === "string" && body.chave.trim()) {
        try { await gravarChave(data.id, body.chave); } catch (e) { await db.from("coep_usuarios").delete().eq("id", data.id); throw e; }
      }
      return { ok: true, id: data.id, codigo: await novoConvite(data.id) };
    }
    case "admin_chave": {
      if (typeof body.id !== "string") throw new Erro("usuario");
      if (body.chave === null) { await db.from("coep_usuarios").update({ chave_cifrada: null, chave_fim: null }).eq("id", body.id); return { ok: true }; }
      await gravarChave(body.id, String(body.chave || ""));
      return { ok: true };
    }
    case "admin_convite": {
      if (typeof body.id !== "string") throw new Erro("usuario");
      const codigo = await novoConvite(body.id);
      await db.from("coep_usuarios").update({ falhas: 0, bloqueado_ate: null }).eq("id", body.id);
      return { ok: true, codigo };
    }
    case "admin_modelo": {
      if (typeof body.id !== "string") throw new Erro("usuario");
      const mf = typeof body.modelo_fixo === "string" && MODELOS[body.modelo_fixo] ? body.modelo_fixo : null;
      await db.from("coep_usuarios").update({ modelo_fixo: mf }).eq("id", body.id);
      return { ok: true };
    }
    case "admin_ativo": {
      if (typeof body.id !== "string" || body.id === u.id) throw new Erro("usuario");
      await db.from("coep_usuarios").update({ ativo: !!body.ativo }).eq("id", body.id);
      if (!body.ativo) await db.from("coep_sessoes").delete().eq("usuario_id", body.id);
      return { ok: true };
    }
  }
  throw new Erro("acao");
}

Deno.serve(async (req) => {
  const origem = req.headers.get("origin") || "";
  if (origem && !ORIGENS.has(origem)) return new Response(JSON.stringify({ ok: false, erro: "origem" }), { status: 403, headers: cabecalhos(origem) });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cabecalhos(origem) });
  if (req.method !== "POST") return new Response(JSON.stringify({ ok: false, erro: "metodo" }), { status: 405, headers: cabecalhos(origem) });
  const tam = Number(req.headers.get("content-length") || NaN);
  if (!Number.isFinite(tam)) return new Response(JSON.stringify({ ok: false, erro: "tamanho" }), { status: 411, headers: cabecalhos(origem) });
  if (tam > MAX_CORPO) return new Response(JSON.stringify({ ok: false, erro: "anexo_grande" }), { status: 413, headers: cabecalhos(origem) });
  try {
    const body = JSON.parse(await req.text());
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Erro("pedido");
    const r = await acao(req, body, origem);
    if (r instanceof Response) return r;
    return new Response(JSON.stringify(r), { headers: cabecalhos(origem) });
  } catch (e) {
    const err = e instanceof Erro ? e : new Erro(e instanceof SyntaxError ? "pedido" : "interno", e instanceof SyntaxError ? 400 : 500);
    if (!(e instanceof Erro)) console.error("coep-chat:", (e as Error).name, (e as Error).message?.slice(0, 200));
    return new Response(JSON.stringify({ ok: false, erro: err.codigo }), { status: err.status, headers: cabecalhos(origem) });
  }
});
