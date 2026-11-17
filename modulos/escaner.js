// Escáner de red: puertos abiertos y vulnerabilidades conocidas en este PC y la red interna (tarea «escaner»).
import { esc, secHead, SEV, pedirTarea, tareaCon, haceRato, lista } from "./ui.js";
const ORDEN = { critica: 0, alta: 1, media: 2, baja: 3, "": 4 };

export async function render(ctx) {
  ctx.root.innerHTML = `<section class="pcard"><p class="muted" style="margin:0 0 12px">Busca puertos abiertos en este PC y en tu red y revisa cada servicio: si pide contraseña, si cifra, si su versión tiene fallas conocidas. <b>No usa contraseñas ni intenta entrar.</b> Solo redes internas: úsalo en tu red o con permiso por escrito.</p>
    <form class="toolbar" id="f" style="margin:0"><input class="field" name="obj" placeholder="Vacío: este PC y tu red · o una IP · o un rango como 192.168.1.0/24" autocomplete="off" spellcheck="false" aria-label="IP o rango">
    <button class="btn primary" id="go">Escanear</button></form><p class="muted mono" id="st" style="margin:10px 0 0;font-size:12.5px"></p></section><div id="res"></div>`;
  const $ = s => ctx.root.querySelector(s), vivo = () => document.body.contains(ctx.root);
  function pintar(d, hora) {
    const res = lista(d.resultados).sort((a, b) => ORDEN[a.peor] - ORDEN[b.peor]);
    $("#st").textContent = `Revisado ${haceRato(hora)} · ${d.objetivo} · ${d.equipos} equipos × ${d.puertos} puertos · ${d.abiertos} abiertos`;
    $("#res").innerHTML = res.length ? `${secHead("Equipos con puertos abiertos", res.length, "Del más grave al más seguro")}` + res.map(x => `<div class="finding ${x.peor || "baja"}">
      <div class="hd">${x.peor ? `<span class="sev ${x.peor}">${SEV[x.peor]}</span>` : `<span class="st st-ok">Sin problemas</span>`}<span class="meta">${esc(x.equipo ? x.equipo + " · " : "")}${esc(x.ip)}</span></div>
      <h3>${lista(x.servicios).map(s => `<span class="chip" title="${esc(s.banner)}">${s.puerto} ${esc(s.servicio || "")}</span>`).join(" ")}</h3>
      ${lista(x.problemas).map(p => `<p style="margin-top:8px"><span class="sev ${p.g}">${SEV[p.g]}</span> <b>${esc(p.t)}.</b> ${esc(p.d)}</p><p class="fix"><b>Qué hacer</b>${esc(p.f)}</p>`).join("")}
      ${lista(x.servicios).some(s => s.banner) ? `<p class="muted mono" style="font-size:12px;margin-top:8px">${lista(x.servicios).filter(s => s.banner).map(s => `${s.puerto}: ${esc(s.banner)}`).join("<br>")}</p>` : ""}</div>`).join("")
      : `<div class="box ok">No hay puertos abiertos en los equipos revisados.</div>`;
    const hall = res.flatMap(x => lista(x.problemas).map(p => ({ sev: p.g, t: `${x.equipo || x.ip}: ${p.t}`, d: p.d, f: p.f, r: `${x.ip}:${p.puerto}` })));
    ctx.done(hall, { title: "Escáner de red", sub: d.objetivo, kpis: [{ k: "Equipos con puertos", v: res.length, lead: true, s: `de ${d.equipos} revisados` }, { k: "Puertos abiertos", v: d.abiertos }, { k: "Críticos y altos", v: hall.filter(h => ORDEN[h.sev] <= 1).length, tono: hall.some(h => ORDEN[h.sev] <= 1) ? "bad" : "" }, { k: "Medios", v: hall.filter(h => h.sev === "media").length }] });
  }
  async function escanear(obj) {
    $("#go").disabled = true;
    try { const t = await tareaCon("escaner", obj, s => $("#st").textContent = `Revisando puertos y servicios… ${s} s`, vivo); pintar(t.datos, t.hora); ctx.log("📡", `Escáner de red: ${t.datos.abiertos} puertos abiertos.`); }
    catch (e) { $("#st").textContent = ""; $("#res").innerHTML = `<div class="box bad">${esc(e.message === "dato no válido" ? "Escribe una IP (192.168.1.20) o un rango (192.168.1.0/24)" : e.message)}.</div>`; }
    if (vivo()) $("#go").disabled = false;
  }
  $("#f").onsubmit = e => { e.preventDefault(); escanear($("#f").obj.value.trim()); };
  try { const t = await pedirTarea("escaner"); if (t.datos) pintar(t.datos, t.hora); else $("#st").textContent = "Todavía no se escaneó. Pulsa «Escanear»."; } catch { }
}
