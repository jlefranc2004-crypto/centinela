// Modo sala: pantalla completa para un monitor o TV en la pared. Rota entre el estado general, los incidentes,
// los equipos de la empresa, la tendencia y la actividad del motor. Flechas para moverse, espacio para pausar, Esc para salir.
import { esc, SEV, haceRato } from "./ui.js";
import { grafico, ultimosDias } from "./graficos.js";

const ROTA = 12000, REFRESCA = 20000;
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3 };
const pedir = async p => { try { const r = await fetch("/api/" + p, { headers: { "X-Centinela": "1" }, cache: "no-store" }); return r.ok ? r.json() : null; } catch { return null; } };

export function abrirSala() {
  if (document.querySelector(".sala")) return;
  const calma = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const el = document.createElement("div");
  el.className = "sala"; el.setAttribute("role", "dialog"); el.setAttribute("aria-label", "Modo sala"); el.tabIndex = -1;
  el.innerHTML = `
    <header><div class="s-marca"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 5l9 3.6v7c0 6-3.9 10-9 12.4C10.9 25.6 7 21.6 7 15.6v-7z" fill="none" stroke="#4a8ad6" stroke-width="1.8" stroke-linejoin="round"/><circle cx="16" cy="15" r="2.4" fill="#fff"/></svg><b>Centinela</b></div>
      <h1 id="sTit"></h1><div class="s-puntos" id="sPuntos"></div><time id="sReloj"></time>
      <button class="btn" id="sSalir">Salir</button></header>
    <div class="s-barra"><span id="sBarra"></span></div>
    <main id="sCuerpo" aria-live="polite"></main>
    <footer class="muted">← → cambiar · espacio pausar · Esc salir · <span id="sDatos"></span></footer>`;
  document.body.appendChild(el);
  const $ = s => el.querySelector(s);
  let datos = {}, i = 0, pausa = false, tRota = null, tDatos = null, tReloj = null;

  const reloj = () => { $("#sReloj").textContent = new Date().toLocaleTimeString("es-PA", { hour: "2-digit", minute: "2-digit", hour12: false }); };
  async function cargar() {
    const [m, e, inv] = await Promise.all([pedir("motor"), pedir("empresa"), pedir("inventario")]);
    datos = { m: m || datos.m, e: e || datos.e, inv: inv || datos.inv, hora: new Date() };
    $("#sDatos").textContent = `datos de las ${datos.hora.toLocaleTimeString("es-PA", { hour: "2-digit", minute: "2-digit", hour12: false })}`;
  }

  // ---------- Diapositivas ----------
  const abiertos = () => arr(datos.m?.incidentes).filter(x => x.estado === "abierto" || x.estado === "revisado").sort((a, b) => ORDEN[a.gravedad] - ORDEN[b.gravedad] || String(b.ultima).localeCompare(String(a.ultima)));
  const flota = () => arr(datos.e?.flota);
  const DIAS = [
    { t: "Estado ahora", ver: () => true, pintar: () => {
      const ab = abiertos(), graves = ab.filter(x => ORDEN[x.gravedad] <= 1).length, yo = datos.e?.yo || {}, cfg = datos.m?.config || {};
      const enLinea = arr(datos.inv?.equipos).filter(x => x.enLinea).length, sinId = arr(datos.inv?.equipos).filter(x => x.enLinea && !x.conocido && !x.esRouter).length;
      const hoy = new Date().toDateString(), resp = arr(datos.m?.acciones).filter(a => a.ok && new Date(a.hora).toDateString() === hoy).length;
      const p = yo.puntaje;
      return `<div class="s-tiles">
        <div class="s-tile ${graves ? "mal" : ab.length ? "aviso" : "bien"}"><span>Incidentes abiertos</span><b>${ab.length}</b><small>${graves ? `${graves} ${graves === 1 ? "grave" : "graves"}` : ab.length ? "ninguno grave" : "todo tranquilo"}</small></div>
        <div class="s-tile ${p == null ? "" : p >= 85 ? "bien" : p >= 65 ? "aviso" : "mal"}"><span>Puntaje de Windows</span><b>${p ?? "—"}<i>/100</i></b><small>${p == null ? "sin chequeo todavía" : yo.problemas ? `${yo.problemas} ${yo.problemas === 1 ? "problema" : "problemas"}` : "sin problemas"}</small></div>
        <div class="s-tile ${sinId ? "aviso" : ""}"><span>Equipos en la red</span><b>${datos.inv?.escaneo ? enLinea : "—"}</b><small>${sinId ? `${sinId} sin identificar` : datos.inv?.escaneo ? "todos conocidos" : "sin escanear"}</small></div>
        <div class="s-tile"><span>Respuestas hoy</span><b>${resp}</b><small>modo ${cfg.respuestaModo === "automatico" ? "automático" : "manual"}</small></div></div>
        <p class="s-linea">${datos.m?.estado?.activo ? `<span class="vivo anim"></span>Motor activo · ${arr(datos.m.reglas).filter(r => r.activa).length} reglas · última revisión ${esc(haceRato(datos.m.estado.ultimoCiclo))} · ${datos.m.estado.senalesHoy ?? 0} señales hoy` : "El motor de detección no está funcionando."}</p>
        ${ab.length ? `<h3 class="s-sub">Lo más importante</h3><ul class="s-lista compacta">${ab.slice(0, 3).map(x => `<li class="${x.gravedad}"><span class="sev ${x.gravedad}">${SEV[x.gravedad]}</span><div><b>${esc(x.titulo)}</b><small>última ${esc(haceRato(x.ultima))}</small></div></li>`).join("")}</ul>` : ""}`;
    } },
    { t: "Incidentes abiertos", ver: () => true, pintar: () => {
      const ab = abiertos().slice(0, 6);
      return ab.length ? `<ul class="s-lista">${ab.map(x => `<li class="${x.gravedad}"><span class="sev ${x.gravedad}">${SEV[x.gravedad]}</span><div><b>${esc(x.titulo)}</b><small>${esc(x.regla)} · ${esc(x.mitre || "")} · ${x.veces} ${x.veces == 1 ? "vez" : "veces"} · última ${esc(haceRato(x.ultima))}</small></div>${arr(x.acciones).some(a => a.ok && !a.deshecha) ? '<span class="st st-ok">Respondido</span>' : ""}</li>`).join("")}</ul>`
        : `<div class="s-vacio"><b>Sin incidentes abiertos</b><span>El motor sigue vigilando este equipo y la red.</span></div>`;
    } },
    { t: "Equipos de la empresa", ver: () => flota().length > 1, pintar: () => `<div class="s-flota">${flota().sort((a, b) => (b.graves || 0) - (a.graves || 0) || (a.puntaje ?? 101) - (b.puntaje ?? 101)).slice(0, 12).map(e => {
      const tarde = !e.esteEquipo && e.minutos > 60, mal = e.graves || (e.puntaje != null && e.puntaje < 65);
      return `<div class="s-pc ${tarde ? "tarde" : mal ? "mal" : "bien"}"><b>${esc(e.equipo)}</b><span class="s-num">${e.puntaje ?? "—"}<i>/100</i></span>
        <small>${tarde ? `sin reportar hace ${e.minutos >= 120 ? Math.round(e.minutos / 60) + " h" : e.minutos + " min"}` : e.graves ? `${e.graves} ${e.graves === 1 ? "incidente grave" : "incidentes graves"}` : `${e.abiertos || 0} incidentes · al día`}</small></div>`; }).join("")}</div>` },
    { t: "Tendencia de 30 días", ver: () => arr(datos.e?.historial).length > 0, pintar: () => `<div class="s-graf"><div><h3>Puntaje de Windows</h3><div id="sG1"></div></div><div><h3>Incidentes abiertos por día</h3><div id="sG2"></div></div></div>`,
      despues: () => { const h = arr(datos.e?.historial); grafico($("#sG1"), ultimosDias(h, "puntaje"), { tipo: "linea", max: 100, sufijo: "/100", alto: 300, nombre: "Puntaje por día" }); grafico($("#sG2"), ultimosDias(h, "abiertos"), { tipo: "barras", alto: 300, nombre: "Incidentes por día" }); } },
    { t: "Actividad del motor", ver: () => arr(datos.m?.actividad).length > 0, pintar: () => `<div class="s-act">${arr(datos.m.actividad).slice(0, 14).map(l => `<div>${esc(l)}</div>`).join("")}</div>` },
  ];

  function mostrar(n) {
    const vis = DIAS.filter(d => d.ver());
    i = ((n % vis.length) + vis.length) % vis.length;
    const d = vis[i];
    $("#sTit").textContent = d.t;
    $("#sPuntos").innerHTML = vis.map((_, k) => `<span class="${k === i ? "on" : ""}"></span>`).join("");
    const c = $("#sCuerpo");
    c.innerHTML = `<div class="s-dia">${d.pintar()}</div>`;
    d.despues?.();
    if (!calma) c.firstElementChild.animate([{ opacity: 0, transform: "translateY(8px)" }, { opacity: 1, transform: "none" }], { duration: 380, easing: "cubic-bezier(.23,1,.32,1)" });
    programar();
  }
  function programar() {
    clearTimeout(tRota);
    const b = $("#sBarra");
    b.style.transition = "none"; b.style.width = "0";
    if (pausa) { b.style.width = "100%"; b.style.opacity = ".35"; return; }
    b.style.opacity = "1";
    requestAnimationFrame(() => requestAnimationFrame(() => { b.style.transition = calma ? "none" : `width ${ROTA}ms linear`; b.style.width = "100%"; }));
    tRota = setTimeout(() => mostrar(i + 1), ROTA);
  }
  function cerrar() {
    clearTimeout(tRota); clearInterval(tDatos); clearInterval(tReloj);
    document.removeEventListener("keydown", teclas, true);
    document.removeEventListener("fullscreenchange", alSalir);
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    el.remove();
  }
  const alSalir = () => { if (!document.fullscreenElement) cerrar(); };
  function teclas(e) {
    if (e.key === "Escape") { e.preventDefault(); cerrar(); }
    else if (e.key === "ArrowRight") mostrar(i + 1);
    else if (e.key === "ArrowLeft") mostrar(i - 1);
    else if (e.key === " ") { e.preventDefault(); pausa = !pausa; programar(); }
    else return;
    e.stopPropagation();
  }

  $("#sSalir").onclick = cerrar;
  document.addEventListener("keydown", teclas, true);
  el.requestFullscreen?.().then(() => document.addEventListener("fullscreenchange", alSalir)).catch(() => {});
  reloj(); tReloj = setInterval(reloj, 15000);
  el.focus();
  $("#sCuerpo").innerHTML = `<div class="s-vacio"><span>Cargando…</span></div>`;
  cargar().then(() => { if (el.isConnected) mostrar(0); });
  tDatos = setInterval(cargar, REFRESCA);   // los datos nuevos aparecen en la siguiente diapositiva
}
