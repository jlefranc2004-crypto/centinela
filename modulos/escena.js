// Maqueta 3D de la red: cada equipo con su forma real (servidor, PC de escritorio, laptop, router, cámara, Internet)
// y sus puertos como conectores iluminados en la base. Pasar el mouse muestra el puerto; hacer clic lo selecciona.
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";

// Colores de estado (mismos que la interfaz)
export const COLOR = { ok: 0x44a282, review: 0xd9a441, timer: 0x4a8ad6, fail: 0xe5566f, closed: 0x55575d };
const ACENTO = 0x4a8ad6, VERDE = 0x44a282, ROJO = 0xe5566f;

const easeOut = t => 1 - Math.pow(1 - t, 3);
const easeInOut = t => t < .5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;

export function crearEscena(canvas, { etiquetas, tip, alElegir, alElegirEquipo, calma = false }) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.3;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;
  renderer.setClearColor(0x000000, 0);

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.fog = new THREE.Fog(0x111114, 55, 110);

  const camera = new THREE.PerspectiveCamera(38, 1, 0.1, 300);
  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true; controls.dampingFactor = .08;
  controls.maxPolarAngle = Math.PI / 2.25; controls.minDistance = 7; controls.maxDistance = 75;
  controls.screenSpacePanning = false;

  // Luz: cielo frío, una luz principal con sombras suaves y un contraluz azul
  scene.add(new THREE.HemisphereLight(0xdfe6ff, 0x16161a, 1.1));
  const key = new THREE.DirectionalLight(0xffffff, 2.4);
  key.position.set(14, 26, 16); key.castShadow = true;
  key.shadow.mapSize.set(2048, 2048);
  Object.assign(key.shadow.camera, { left: -30, right: 30, top: 30, bottom: -30, near: 1, far: 80 });
  key.shadow.bias = -0.0004; key.shadow.radius = 4;
  scene.add(key);
  const rim = new THREE.DirectionalLight(0x6aa6e8, .9); rim.position.set(-18, 10, -16); scene.add(rim);

  // Suelo: mate, recibe sombras, con una rejilla tenue
  const suelo = new THREE.Mesh(new THREE.PlaneGeometry(220, 220), new THREE.MeshStandardMaterial({ color: 0x141416, roughness: .95, metalness: 0 }));
  suelo.rotation.x = -Math.PI / 2; suelo.receiveShadow = true; scene.add(suelo);
  const rejilla = new THREE.GridHelper(90, 45, 0x2a2a2f, 0x1c1c20);
  rejilla.position.y = .003; rejilla.material.transparent = true; rejilla.material.opacity = .5; scene.add(rejilla);

  // ---------- Materiales ----------
  const std = (color, metalness, roughness, extra = {}) => new THREE.MeshStandardMaterial({ color, metalness, roughness, ...extra });
  const MAT = {
    grafito: std(0x4a4d55, .75, .32), oscuro: std(0x2c2e34, .65, .42), plastico: std(0x24252a, .15, .5),
    panel: std(0x17181c, .4, .38), plata: std(0xb8bec8, .95, .2), gris: std(0x5a5c63, .55, .4),
    blanco: std(0xe8e9eb, .05, .45), base: std(0x26262b, .25, .7), conector: std(0x101013, .3, .5),
    vidrio: std(0x0b0c10, .2, .05, { transparent: true, opacity: .55 }), lente: std(0x050506, .9, .1),
    cable: std(0x26272c, .3, .7),
  };
  const led = color => new THREE.MeshStandardMaterial({ color: 0x000000, emissive: color, emissiveIntensity: 1.6 });

  // Texturas dibujadas: pantalla con la interfaz de Centinela y teclado
  function texturaPantalla(nombre) {
    const c = document.createElement("canvas"); c.width = 512; c.height = 300;
    const g = c.getContext("2d");
    g.fillStyle = "#101014"; g.fillRect(0, 0, 512, 300);
    g.fillStyle = "#17171b"; g.fillRect(0, 0, 92, 300);
    g.fillStyle = "#4a8ad6"; g.fillRect(14, 16, 22, 22);
    for (let i = 0; i < 6; i++) { g.fillStyle = i === 0 ? "#e8e8ea" : "#55575d"; g.fillRect(14, 60 + i * 26, 62, 7); }
    g.fillStyle = "#e8e8ea"; g.font = "600 22px sans-serif"; g.fillText(String(nombre).slice(0, 22), 112, 40);
    g.fillStyle = "#1b1a1f"; g.fillRect(112, 58, 380, 70);
    [["#44a282", 120], ["#d9a441", 60], ["#e5566f", 40], ["#4a8ad6", 80]].forEach(([col, w], i) => { g.fillStyle = col; g.fillRect(124 + i * 92, 100, w * .7, 10); });
    g.fillStyle = "#1b1a1f"; g.fillRect(112, 142, 380, 140);
    for (let i = 0; i < 6; i++) { g.fillStyle = "#2b2b31"; g.fillRect(126, 158 + i * 20, 350, 2); g.fillStyle = i === 1 ? "#e5566f" : "#8a8c92"; g.fillRect(126, 150 + i * 20, 40 + (i * 37) % 120, 6); }
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 4; return t;
  }
  function texturaCelular() {
    const c = document.createElement("canvas"); c.width = 160; c.height = 320;
    const g = c.getContext("2d");
    g.fillStyle = "#0f1116"; g.fillRect(0, 0, 160, 320);
    g.fillStyle = "#e8e8ea"; g.font = "600 30px sans-serif"; g.fillText("9:41", 46, 70);
    const colores = ["#4a8ad6", "#44a282", "#d9a441", "#e5566f", "#8a8c92", "#5fc39c", "#86b6ec", "#bdbdc0"];
    for (let r = 0; r < 4; r++) for (let k = 0; k < 4; k++) { g.fillStyle = colores[(r * 4 + k) % colores.length]; g.fillRect(16 + k * 34, 120 + r * 40, 24, 24); }
    g.fillStyle = "#2b2b31"; g.fillRect(50, 296, 60, 6);
    const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
  }
  let texTeclado = null;
  function texturaTeclado() {
    if (texTeclado) return texTeclado;
    const c = document.createElement("canvas"); c.width = 512; c.height = 180;
    const g = c.getContext("2d");
    g.fillStyle = "#121215"; g.fillRect(0, 0, 512, 180);
    g.fillStyle = "#24252a";
    for (let r = 0; r < 5; r++) for (let k = 0; k < 14; k++) g.fillRect(8 + k * 35.5, 8 + r * 33, 31, 28);
    g.fillRect(130, 8 + 5 * 33 - 2, 250, 0);
    texTeclado = new THREE.CanvasTexture(c); texTeclado.colorSpace = THREE.SRGBColorSpace; return texTeclado;
  }

  const caja = (w, h, d, mat, r = 0) => {
    const m = new THREE.Mesh(r ? new RoundedBoxGeometry(w, h, d, 2, r) : new THREE.BoxGeometry(w, h, d), mat);
    m.castShadow = true; m.receiveShadow = true; return m;
  };
  const cilindro = (rt, rb, h, mat, seg = 20) => { const m = new THREE.Mesh(new THREE.CylinderGeometry(rt, rb, h, seg), mat); m.castShadow = true; return m; };

  // Luces que parpadean (actividad de red y de disco)
  let parpadeos = [];
  function lucecita(color, w = .06, h = .04, d = .02, ritmo = 1) {
    const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), led(color));
    parpadeos.push({ m, fase: Math.random() * 10, ritmo: ritmo * (.6 + Math.random() * 1.4) });
    return m;
  }

  // ---------- Modelos de cada equipo ----------
  // Cada constructor devuelve { g: grupo, ancho, fondo, alto }
  const MODELOS = {
    server(d) {
      const g = new THREE.Group(), W = 2.4, D = 1.8, unidades = 5, H = unidades * .52 + .35;
      const marco = caja(W, H, D, MAT.oscuro, .05); marco.position.y = H / 2; g.add(marco);
      const techo = caja(W + .04, .06, D + .04, MAT.grafito); techo.position.y = H + .03; g.add(techo);
      for (let i = 0; i < unidades; i++) {
        const y = .28 + i * .52 + .2;
        const u = caja(W - .2, .42, .08, MAT.panel); u.position.set(0, y, D / 2 + .01); g.add(u);
        for (let b = 0; b < 6; b++) { const bahia = caja(.24, .28, .03, MAT.gris); bahia.position.set(-.86 + b * .28, y, D / 2 + .06); g.add(bahia); }
        for (const x of [-1.06, 1.06]) { const asa = caja(.05, .32, .06, MAT.plata); asa.position.set(x, y, D / 2 + .07); g.add(asa); }
        const l1 = lucecita(VERDE); l1.position.set(.86, y + .08, D / 2 + .06); g.add(l1);
        const l2 = lucecita(ACENTO, .06, .04, .02, 2.2); l2.position.set(.86, y - .06, D / 2 + .06); g.add(l2);
      }
      return { g, ancho: W, fondo: D, alto: H + .1 };
    },
    desktop(d) {
      const g = new THREE.Group();
      // Monitor
      const pie = caja(.9, .06, .55, MAT.grafito, .02); pie.position.set(-.55, .03, -.2); g.add(pie);
      const cuello = caja(.12, .95, .1, MAT.grafito); cuello.position.set(-.55, .5, -.32); g.add(cuello);
      const marco = caja(2.7, 1.6, .1, MAT.plastico, .03); marco.position.set(-.55, 1.62, -.25); g.add(marco);
      const pantalla = new THREE.Mesh(new THREE.PlaneGeometry(2.55, 1.44), new THREE.MeshBasicMaterial({ map: texturaPantalla(d.name), toneMapped: false }));
      pantalla.position.set(-.55, 1.63, -.195); g.add(pantalla);
      // Teclado
      const teclado = caja(2.0, .06, .62, MAT.plastico, .02); teclado.position.set(-.55, .04, .55); g.add(teclado);
      const teclas = new THREE.Mesh(new THREE.PlaneGeometry(1.92, .56), new THREE.MeshStandardMaterial({ map: texturaTeclado(), roughness: .7 }));
      teclas.rotation.x = -Math.PI / 2; teclas.position.set(-.55, .072, .55); g.add(teclas);
      // Torre
      const torre = caja(.95, 2.15, 1.9, MAT.plastico, .05); torre.position.set(1.55, 1.075, -.05); g.add(torre);
      const frente = caja(.08, 1.9, .03, MAT.plata); frente.position.set(1.55, 1.1, .91); g.add(frente);
      const vidrio = caja(.02, 1.8, 1.6, MAT.vidrio); vidrio.position.set(1.07, 1.1, -.05); g.add(vidrio);
      const encendido = lucecita(ACENTO, .07, .07, .02, .3); encendido.position.set(1.55, 1.95, .92); g.add(encendido);
      const disco = lucecita(VERDE, .05, .03, .02, 3); disco.position.set(1.72, 1.95, .92); g.add(disco);
      return { g, ancho: 4.2, fondo: 1.9, alto: 2.5 };
    },
    laptop(d) {
      const g = new THREE.Group(), W = 2.7, D = 1.8;
      const base = caja(W, .12, D, MAT.grafito, .04); base.position.y = .06; g.add(base);
      const teclas = new THREE.Mesh(new THREE.PlaneGeometry(W - .3, .82), new THREE.MeshStandardMaterial({ map: texturaTeclado(), roughness: .7 }));
      teclas.rotation.x = -Math.PI / 2; teclas.position.set(0, .122, -.22); g.add(teclas);
      const touchpad = new THREE.Mesh(new THREE.PlaneGeometry(.9, .48), std(0x232428, .4, .35));
      touchpad.rotation.x = -Math.PI / 2; touchpad.position.set(0, .122, .52); g.add(touchpad);
      const bisagra = new THREE.Group(); bisagra.position.set(0, .12, -D / 2 + .03); g.add(bisagra);
      bisagra.rotation.x = -0.3;
      const tapa = caja(W, 1.72, .07, MAT.grafito, .03); tapa.position.set(0, .86, 0); bisagra.add(tapa);
      const pantalla = new THREE.Mesh(new THREE.PlaneGeometry(W - .2, 1.55), new THREE.MeshBasicMaterial({ map: texturaPantalla(d.name), toneMapped: false }));
      pantalla.position.set(0, .87, .037); bisagra.add(pantalla);
      const actividad = lucecita(VERDE, .05, .02, .04, 2.5); actividad.position.set(-1.1, .1, D / 2 + .01); g.add(actividad);
      return { g, ancho: W, fondo: D + .3, alto: 1.9 };
    },
    router(d) {
      const g = new THREE.Group(), W = 2.5, D = 1.55;
      const claro = /huawei|zte|nokia/i.test(d.vendor || "");
      const cuerpo = caja(W, .4, D, claro ? MAT.blanco : MAT.oscuro, .12); cuerpo.position.y = .3; g.add(cuerpo);
      const patas = [[-1, -.55], [1, -.55], [-1, .55], [1, .55]];
      for (const [x, z] of patas) { const p = cilindro(.06, .06, .1, MAT.plastico, 10); p.position.set(x, .05, z); g.add(p); }
      // Fila de luces frontales: encendido, fibra, internet, LAN 1-4, Wi-Fi
      for (let i = 0; i < 8; i++) { const l = lucecita(i === 0 ? VERDE : i === 7 ? ACENTO : VERDE, .07, .035, .02, i === 0 ? .2 : 1.8); l.position.set(-.85 + i * .24, .38, D / 2 + .005); g.add(l); }
      // Antenas
      for (const [x, r] of [[-1.05, .12], [1.05, -.12]]) {
        const a = new THREE.Group(); a.position.set(x, .45, -D / 2 + .1); a.rotation.z = r; g.add(a);
        const bisagra = cilindro(.09, .09, .12, MAT.plastico, 12); bisagra.rotation.x = Math.PI / 2; a.add(bisagra);
        const vara = cilindro(.055, .07, 1.35, MAT.plastico, 12); vara.position.y = .7; a.add(vara);
      }
      return { g, ancho: W, fondo: D, alto: 1.9 };
    },
    iot(d) {
      const g = new THREE.Group();
      const placa = caja(.5, .08, .5, MAT.gris, .02); placa.position.y = .04; g.add(placa);
      const poste = cilindro(.07, .07, 1.5, MAT.gris, 12); poste.position.y = .8; g.add(poste);
      const cuerpo = new THREE.Group(); cuerpo.position.set(0, 1.6, .1); cuerpo.rotation.x = .25; g.add(cuerpo);
      const carcasa = cilindro(.3, .3, 1.15, MAT.blanco, 24); carcasa.rotation.x = Math.PI / 2; cuerpo.add(carcasa);
      const visera = caja(.7, .05, 1.0, MAT.blanco, .02); visera.position.set(0, .33, .12); cuerpo.add(visera);
      const lente = cilindro(.2, .2, .06, MAT.lente, 24); lente.rotation.x = Math.PI / 2; lente.position.z = .6; cuerpo.add(lente);
      const grabando = lucecita(ROJO, .05, .05, .02, .5); grabando.position.set(.18, -.15, .58); cuerpo.add(grabando);
      return { g, ancho: 1.4, fondo: 1.4, alto: 2.2 };
    },
    cloud(d) {
      const g = new THREE.Group();
      const nucleo = new THREE.Mesh(new THREE.SphereGeometry(1.9, 40, 24), std(0x0f141c, .2, .6)); nucleo.position.y = 2.6; g.add(nucleo);
      const malla = new THREE.LineSegments(new THREE.WireframeGeometry(new THREE.IcosahedronGeometry(2.05, 2)), new THREE.LineBasicMaterial({ color: ACENTO, transparent: true, opacity: .4 }));
      malla.position.y = 2.6; g.add(malla);
      const anillo = new THREE.Mesh(new THREE.TorusGeometry(2.7, .025, 8, 96), new THREE.MeshBasicMaterial({ color: ACENTO, transparent: true, opacity: .5 }));
      anillo.position.y = 2.6; anillo.rotation.x = Math.PI / 2.4; g.add(anillo);
      g.userData.gira = [malla, anillo];
      return { g, ancho: 4, fondo: 4, alto: 5 };
    },
    phone(d) {
      const g = new THREE.Group();
      const soporte = caja(.9, .1, .7, MAT.gris, .04); soporte.position.y = .05; g.add(soporte);
      const cuerpo = new THREE.Group(); cuerpo.position.set(0, .1, -.05); cuerpo.rotation.x = -.18; g.add(cuerpo);
      const telefono = caja(.62, 1.25, .07, MAT.plastico, .06); telefono.position.y = .64; cuerpo.add(telefono);
      const pantalla = new THREE.Mesh(new THREE.PlaneGeometry(.56, 1.17), new THREE.MeshBasicMaterial({ map: texturaCelular(), toneMapped: false }));
      pantalla.position.set(0, .64, .037); cuerpo.add(pantalla);
      return { g, ancho: 1, fondo: .8, alto: 1.4 };
    },
    tv(d) {
      const g = new THREE.Group();
      const pie = caja(1.2, .05, .5, MAT.grafito, .02); pie.position.y = .025; g.add(pie);
      const cuello = caja(.14, .5, .08, MAT.grafito); cuello.position.set(0, .3, -.05); g.add(cuello);
      const marco = caja(3.2, 1.85, .08, MAT.plastico, .02); marco.position.set(0, 1.45, 0); g.add(marco);
      const pantalla = new THREE.Mesh(new THREE.PlaneGeometry(3.08, 1.73), new THREE.MeshBasicMaterial({ map: texturaPantalla(d.name), toneMapped: false }));
      pantalla.position.set(0, 1.45, .045); g.add(pantalla);
      const enc = lucecita(ROJO, .05, .02, .02, .1); enc.position.set(1.4, .56, .05); g.add(enc);
      return { g, ancho: 3.3, fondo: .6, alto: 2.4 };
    },
    printer(d) {
      const g = new THREE.Group();
      const cuerpo = caja(1.9, .75, 1.35, MAT.blanco, .06); cuerpo.position.y = .375; g.add(cuerpo);
      const tapa = caja(1.7, .08, 1.0, MAT.gris, .03); tapa.position.set(0, .79, -.1); g.add(tapa);
      const bandeja = caja(1.3, .04, .55, MAT.gris, .02); bandeja.position.set(0, .3, .9); g.add(bandeja);
      const hoja = caja(1.0, .01, .45, std(0xf4f4f2, 0, .9)); hoja.position.set(0, .33, .9); g.add(hoja);
      const panel = caja(.5, .06, .25, MAT.panel, .02); panel.position.set(.55, .76, .45); g.add(panel);
      const luz = lucecita(VERDE, .05, .03, .03, .4); luz.position.set(.35, .8, .5); g.add(luz);
      return { g, ancho: 2, fondo: 1.9, alto: 1 };
    },
    nas(d) {
      const g = new THREE.Group();
      const cuerpo = caja(1.0, 1.2, 1.3, MAT.oscuro, .06); cuerpo.position.y = .6; g.add(cuerpo);
      for (let b = 0; b < 4; b++) {
        const bahia = caja(.18, .85, .03, MAT.gris, .01); bahia.position.set(-.3 + b * .2, .62, .66); g.add(bahia);
        const l = lucecita(b % 2 ? ACENTO : VERDE, .05, .03, .02, 2.5); l.position.set(-.3 + b * .2, 1.1, .67); g.add(l);
      }
      return { g, ancho: 1.1, fondo: 1.4, alto: 1.3 };
    },
    device(d) {
      const g = new THREE.Group();
      const cuerpo = caja(.95, .45, .95, MAT.oscuro, .1); cuerpo.position.y = .225; g.add(cuerpo);
      const antena = cilindro(.04, .05, .7, MAT.plastico, 10); antena.position.set(.32, .7, -.32); g.add(antena);
      const luz = lucecita(d.privada === false ? ACENTO : VERDE, .25, .03, .02, 1.2); luz.position.set(0, .3, .48); g.add(luz);
      return { g, ancho: 1, fondo: 1, alto: .9 };
    },
    node(d) {
      const g = new THREE.Group();
      const disco = cilindro(.55, .62, .2, MAT.oscuro, 32); disco.position.y = .1; g.add(disco);
      const aro = new THREE.Mesh(new THREE.TorusGeometry(.5, .03, 8, 48), led(d.privada ? VERDE : ACENTO)); aro.rotation.x = Math.PI / 2; aro.position.y = .21; g.add(aro);
      const torre = caja(.42, .7, .42, MAT.grafito, .04); torre.position.y = .55; g.add(torre);
      const luz = lucecita(d.privada ? VERDE : ACENTO, .2, .03, .02, 1.5); luz.position.set(0, .7, .22); g.add(luz);
      return { g, ancho: 1.3, fondo: 1.3, alto: 1.1 };
    },
  };

  // ---------- Construcción del mundo ----------
  let mundo = null, conectores = [], cuerpos = [], paquetes = [], ataque = [], porId = {}, girar = [], primera = true;
  const cablesMat = MAT.cable;

  function liberar(obj) {
    obj.traverse(o => {
      o.geometry?.dispose();
      const ms = Array.isArray(o.material) ? o.material : o.material ? [o.material] : [];
      for (const m of ms) if (!Object.values(MAT).includes(m)) { if (m.map && m.map !== texTeclado) m.map.dispose(); m.dispose(); }
    });
  }

  function construir(equipos, enlaces, ataques = [], opciones = {}) {
    if (mundo) { scene.remove(mundo); liberar(mundo); }
    mundo = new THREE.Group(); scene.add(mundo);
    conectores = []; cuerpos = []; paquetes = []; ataque = []; porId = {}; girar = []; parpadeos = [];
    etiquetas.innerHTML = "";
    for (const d of equipos) {
      porId[d.id] = d;
      const raiz = new THREE.Group(); raiz.position.set(...d.pos); mundo.add(raiz); d.obj = raiz;
      const modelo = (MODELOS[d.kind] || MODELOS.node)(d);
      if (modelo.g.userData.gira) girar.push(...modelo.g.userData.gira);
      const n = d.ports.length;
      let altoBase = 0;
      if (n || !["cloud", "node"].includes(d.kind)) {
        // Base con los puertos: conectores en filas de hasta 8 delante del equipo
        const cols = Math.max(1, Math.min(n, 8)), filas = Math.ceil(n / 8);
        const zonaPuertos = n ? filas * .44 + .3 : .2;
        const W = Math.max(modelo.ancho + .7, cols * .46 + .6), D = modelo.fondo + zonaPuertos + .45;
        altoBase = .22;
        const base = caja(W, altoBase, D, MAT.base, .06); base.position.set(0, altoBase / 2, 0); raiz.add(base);
        const borde = new THREE.Mesh(new THREE.BoxGeometry(W - .1, .012, .012), led(d.edge ?? ACENTO));
        borde.position.set(0, altoBase - .02, D / 2 - .005); raiz.add(borde);
        modelo.g.position.set(0, altoBase, -D / 2 + modelo.fondo / 2 + .25);
        d.ports.forEach((p, i) => {
          const f = Math.floor(i / 8), c = i % 8, enFila = Math.min(8, n - f * 8);
          const x = (c - (enFila - 1) / 2) * .46, z = D / 2 - .32 - (filas - 1 - f) * .44;
          const conector = caja(.38, .14, .3, MAT.conector, .03);
          conector.position.set(x, altoBase + .07, z);
          const luz = new THREE.Mesh(new THREE.BoxGeometry(.26, .02, .18), led(COLOR[p.status]));
          luz.position.y = .075; conector.add(luz);
          conector.userData = { equipo: d, puerto: p, luz, y0: altoBase + .07, subir: 0 };
          p.mesh = conector; p.luz = luz;
          raiz.add(conector); conectores.push(conector);
          pintar(p);
        });
      }
      raiz.add(modelo.g);
      d.alto = altoBase + modelo.alto;
      if (alElegirEquipo) {
        const golpe = new THREE.Mesh(new THREE.BoxGeometry(modelo.ancho + .4, d.alto, modelo.fondo + .4), new THREE.MeshBasicMaterial({ transparent: true, opacity: 0, depthWrite: false }));
        golpe.position.set(0, d.alto / 2, modelo.g.position.z || 0); golpe.userData = { equipo: d }; raiz.add(golpe); cuerpos.push(golpe);
      }
      const el = document.createElement("div"); el.className = "tag3d" + (d.kind === "node" ? " mini" : "");
      el.innerHTML = `<b>${esc(d.name)}</b>${d.sub ? `<small>${esc(d.sub)}</small>` : ""}`;
      etiquetas.appendChild(el); d.etiqueta = el;
    }
    const cable = (a, b, color, cuantos, vel, lista) => {
      const A = porId[a], B = porId[b]; if (!A || !B) return;
      const pa = new THREE.Vector3(...A.pos).setY(.06), pb = new THREE.Vector3(...B.pos).setY(.06);
      const medio = pa.clone().lerp(pb, .5); medio.y = .06;
      const curva = new THREE.QuadraticBezierCurve3(pa, medio, pb);
      const tubo = new THREE.Mesh(new THREE.TubeGeometry(curva, 24, .045, 6), cablesMat); tubo.receiveShadow = true; mundo.add(tubo);
      for (let i = 0; i < cuantos; i++) {
        const m = new THREE.Mesh(new THREE.SphereGeometry(.09, 12, 8), new THREE.MeshBasicMaterial({ color }));
        m.userData = { curva, t: Math.random(), v: vel * (.6 + Math.random() * .6) };
        mundo.add(m); paquetes.push(m); lista?.push(m);
      }
    };
    for (const l of enlaces) cable(l[0], l[1], l[2] ?? ACENTO, l[3] ?? 5, .22);
    for (const l of ataques) cable(l[0], l[1], ROJO, 8, .42, ataque);
    if (opciones.vista) vistaInicial(opciones.vista, primera && !calma);
    primera = false;
  }

  // ---------- Estado de los conectores ----------
  function pintar(p) {
    if (!p.luz) return;
    p.luz.material.emissive.setHex(COLOR[p.status]);
    p.luz.material.emissiveIntensity = p.status === "closed" ? .15 : 1.6;
  }
  let elegido = null, contorno = null;
  function seleccionar(p) {
    elegido = p || null;
    if (contorno) { contorno.parent?.remove(contorno); contorno.geometry.dispose(); contorno = null; }
    if (p?.mesh) {
      contorno = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(.46, .2, .38)), new THREE.LineBasicMaterial({ color: 0xffffff }));
      p.mesh.add(contorno);
    }
  }
  function verAtaque(visible) { for (const m of ataque) m.visible = visible; }

  // ---------- Cámara ----------
  let viaje = null;
  function volar(destino, mira, ms) {
    if (calma || !ms) { camera.position.copy(destino); controls.target.copy(mira); return; }
    viaje = { de: camera.position.clone(), a: destino, mdesde: controls.target.clone(), mhasta: mira, t0: performance.now(), ms, curva: ms > 1000 ? easeOut : easeInOut };
  }
  controls.addEventListener("start", () => { viaje = null; });
  const VISTAS = { demo: [[16, 27, 37], [0, 1, 1]], real: [[12, 22, 29], [-4, 1, -2]] };
  let vistaActual = "demo";
  function vistaInicial(cual = vistaActual, intro = false) {
    vistaActual = cual;
    const [p, t] = VISTAS[cual] || VISTAS.demo;
    const destino = new THREE.Vector3(...p), mira = new THREE.Vector3(...t);
    if (intro) { camera.position.set(p[0] * 1.9, p[1] * 2.2, p[2] * 1.9); controls.target.copy(mira); volar(destino, mira, 1600); }
    else volar(destino, mira, 650);
  }
  function enfocar(d) {
    if (!d?.obj) return vistaInicial();
    const mira = d.obj.position.clone().setY(Math.min(d.alto || 1, 2.5) * .45);
    const dir = camera.position.clone().sub(controls.target).normalize();
    volar(mira.clone().add(dir.multiplyScalar(10)), mira, 700);
  }
  function zoom(f) {
    const v = camera.position.clone().sub(controls.target).multiplyScalar(f), len = v.length();
    if (len < controls.minDistance || len > controls.maxDistance) return;
    volar(controls.target.clone().add(v), controls.target.clone(), 260);
  }

  // ---------- Mouse: pasar por encima y elegir ----------
  const ray = new THREE.Raycaster(), mouse = new THREE.Vector2();
  let encima = null, abajo = null;
  function tocar(e) {
    const r = canvas.getBoundingClientRect();
    mouse.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
    ray.setFromCamera(mouse, camera);
    return ray.intersectObjects(conectores, false)[0]?.object || ray.intersectObjects(cuerpos, false)[0]?.object || null;
  }
  canvas.addEventListener("pointermove", e => {
    const o = tocar(e);
    if (encima && encima !== o && encima.userData.puerto) encima.userData.subir = 0;
    encima = o;
    canvas.style.cursor = o ? "pointer" : "grab";
    if (o) {
      const { puerto: p, equipo: d } = o.userData, r = canvas.getBoundingClientRect();
      if (p) { o.userData.subir = 1; tip.innerHTML = `<b>${p.port}</b> ${esc(p.svc)}<small>${esc(d.name)} · ${esc(p.estadoTxt || "")}</small>`; }
      else tip.innerHTML = `${esc(d.name)}<small>${esc(d.tipoTxt || "")}${d.sub ? " · " + esc(d.sub) : ""}</small>`;
      tip.style.transform = `translate(${e.clientX - r.left + 14}px, ${e.clientY - r.top + 14}px)`;
      tip.hidden = false;
    } else tip.hidden = true;
  });
  canvas.addEventListener("pointerleave", () => { tip.hidden = true; if (encima) encima.userData.subir = 0; encima = null; });
  canvas.addEventListener("pointerdown", e => { abajo = [e.clientX, e.clientY]; });
  canvas.addEventListener("pointerup", e => {
    if (!abajo || Math.hypot(e.clientX - abajo[0], e.clientY - abajo[1]) > 5) return; // arrastrar no cuenta como clic
    const o = tocar(e);
    if (o?.userData.puerto) alElegir(o.userData.equipo, o.userData.puerto);
    else if (o) alElegirEquipo?.(o.userData.equipo);
  });

  // ---------- Dibujo ----------
  const contenedor = canvas.parentElement, v = new THREE.Vector3();
  function redimensionar() {
    const w = contenedor.clientWidth, h = contenedor.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false); camera.aspect = w / h; camera.updateProjectionMatrix();
  }
  addEventListener("resize", redimensionar);
  let activa = true;
  const reloj = new THREE.Clock();
  function bucle() {
    requestAnimationFrame(bucle);
    const dt = Math.min(reloj.getDelta(), .05), t = reloj.elapsedTime;
    if (!activa || document.hidden) return;
    if (viaje) {
      const k = Math.min(1, (performance.now() - viaje.t0) / viaje.ms), e = viaje.curva(k);
      camera.position.lerpVectors(viaje.de, viaje.a, e); controls.target.lerpVectors(viaje.mdesde, viaje.mhasta, e);
      if (k >= 1) viaje = null;
    }
    for (const m of paquetes) { const u = m.userData; u.t = (u.t + dt * u.v * (calma ? .1 : .5)) % 1; m.position.copy(u.curva.getPoint(u.t)).setY(.12); }
    for (const c of conectores) {
      const u = c.userData, p = u.puerto, sel = p === elegido;
      const meta = u.y0 + (sel ? .14 : u.subir ? .08 : 0);
      c.position.y += (meta - c.position.y) * Math.min(1, dt * 14);
      if (calma) continue;
      if (p.status === "fail") u.luz.material.emissiveIntensity = 1.1 + .9 * Math.sin(t * 5);
      else if (p.status === "timer") u.luz.material.emissiveIntensity = 1.2 + .6 * Math.sin(t * 2.4);
    }
    if (!calma) {
      for (const b of parpadeos) b.m.material.emissiveIntensity = Math.sin(t * 3 * b.ritmo + b.fase) > .2 ? 1.8 : .25;
      for (const o of girar) o.rotation.y += dt * .12;
    }
    controls.update();
    renderer.render(scene, camera);
    // Etiquetas HTML encima de cada equipo
    const w = contenedor.clientWidth, h = contenedor.clientHeight;
    for (const d of Object.values(porId)) {
      if (!d.etiqueta) continue;
      v.set(d.pos[0], (d.alto || 1) + .5, d.pos[2]).project(camera);
      const visible = v.z < 1 && Math.abs(v.x) < 1.1 && Math.abs(v.y) < 1.1;
      d.etiqueta.style.display = visible ? "" : "none";
      if (visible) d.etiqueta.style.transform = `translate(${((v.x + 1) / 2 * w).toFixed(1)}px, ${((1 - v.y) / 2 * h).toFixed(1)}px) translate(-50%, -100%)`;
    }
  }
  redimensionar(); bucle();

  return {
    construir, pintar, seleccionar, enfocar, vistaInicial, zoom, verAtaque, redimensionar,
    activar(si) { activa = si; if (si) { redimensionar(); reloj.getDelta(); } },
  };
}

function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
