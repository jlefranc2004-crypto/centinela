// Palabras en español para generar frases de contraseña (sin tildes ni ñ, para escribirlas en cualquier teclado).
// Cada palabra elegida al azar suma unos 9,4 bits: 6 palabras dan más de 56 bits y 7 más de 66.
const TEXTO = `
abeja abrazo abrigo abuelo aceite acero agua aguila ahorro aire ajedrez alambre alba alcalde aldea alegre alfombra algodon alma almendra almohada altura amapola amarillo amigo ancla andamio anillo antena antojo anzuelo apio arado arana arbol arcilla arco arena armario aroma arpa arroz arte asiento ataque atlas atun aula aurora avena aventura avion ayuda azucar azul
bahia baile balanza balcon ballena balsa banco bandera banda barco barniz barro bastion bateria baul bebida belleza beso biblioteca bicicleta bigote billete bizcocho blanco bloque boca bocina bodega bolsa bombero bosque bota botella boton brasa brazo brillo brisa broche brujula bufanda buho burbuja buzon
caballo cabeza cable cabra cacao cactus cadena cafe caja cajon calabaza calcetin caldo calle calma cama camello camino camisa campana campo canal canasta cancion candado canela cangrejo canoa cantera capitan capsula cara caracol carbon carga carpeta carro carta casa cascada castillo cebolla cedro ceja cemento cena centro cepillo cerca cereza cerro cesta chaleco chispa chocolate cielo ciervo cine cinta circo ciruela ciudad clavel clima cobre cocina coco codo cohete cojin colina collar color columna cometa cometa concha conejo copa coral corbeta cordero corneta corona correo cortina cosecha costa crater crema cristal cuaderno cuadro cubo cuchara cuello cuerda cueva cumbre cuna cupula
dado danza dardo delfin desierto diamante diario diente disco doctor domingo dragon ducha dulce duna durazno
eco eclipse edificio ejemplo elefante elixir embudo enano encaje energia enigma ensalada escalera escoba escudo espada espejo espiga esponja establo estacion estanque estrella etapa examen
fabrica faro farol fiesta figura fila filtro flauta flecha flor foca fogata fondo fontana forma fortuna fresa frijol frontera fruta fuego fuente fusil futbol
gacela galaxia galleta gallo ganso garaje garza gato gaviota gema genio gigante girasol globo golondrina goma gorila gorra gota grano granja grillo grulla guante guitarra gusano
hacha hada halcon hamaca harina helado helecho herencia herradura hielo hierba hierro higo hilo historia hogar hoja hongo horizonte hormiga horno hotel huella huerto hueso huevo humo huracan
iglesia iglu iman impulso incienso indice insecto invierno isla
jabon jade jaguar jardin jarra jaula jinete jirafa joya juego jugo juguete jungla justicia
kayak kilo kiosco koala
labio ladrillo lago lagarto lamina lampara lana lancha langosta lapiz largo laurel lava lazo leche lechuga lena leon letra libro lima limon linterna lirio llama llanura llave lluvia lobo lombriz loro luna lupa luz
madera maestro magia maiz maleta malla mango mani mano manta manzana mapa mar marco mareo marfil mariposa martillo mascara matiz mazo medalla melon menta mercado meseta metal miel milagro mina mirlo mochila molino moneda mono montana morado mosaico motor mueble muelle mundo muralla museo musica
nabo naranja nariz natilla nave neblina nectar nido nieve niebla nogal norte nota nube nudo nuez numero
oasis obra oceano ocaso oeste oficina ola olivo olla ombligo onda orbita orca orquidea oruga oso otono oveja oxigeno
paja pajaro pala palacio palma paloma pan panal pantalla panuelo papel paquete paraguas parque pasillo pasto patio pato pavo payaso pecera pedal peine pelota pera perfume perla perro pesca piano pico piedra pimienta pino pintura pinza pirata pista pizarra planeta plata platano plato playa pluma polen pollo polvo portal postre potro pozo pradera premio prisma puente puerta pulpo puma punto pupitre
queso quetzal quinta
radar radio raiz rama rana rastro raton rayo receta red refugio regalo reina reloj remo rio roble roca rocio rodilla rojo rosa rubi rueda ruido ruta
sabana sabor sal salmon salsa saltamontes sandia sardina sarten selva semilla sendero serpiente silla sirena sol soldado sombra sombrero sonido sopa sotano suelo sueno
tabla taco tambor tapiz taza teatro techo tejado tela telefono templo tenedor tesoro tierra tigre tijera timbre tinta toalla tomate tormenta torre tortuga tractor trigo trompeta trueno tucan tulipan tunel turquesa
uva urna unicornio universo
vaca vagon valle vapor vaso vela velero ventana verano verde vereda vestido viaje viento vinagre violeta violin volcan
yate yegua yeso yogur yunque
zafiro zanahoria zapato zarza zorro zumo
abierto agil alto amable antiguo audaz breve brillante bravo calido callado claro comodo curioso dorado enorme fiel firme fresco fuerte gentil gordo grande grueso hondo ligero limpio lento lejano listo loco lunar mojado nuevo noble oscuro pesado plano pronto rapido raro real redondo rico sabio salado sano seco sereno sencillo suave tibio tranquilo valiente veloz viejo vivo
`;
export const PALABRAS = [...new Set(TEXTO.split(/\s+/).filter(p => /^[a-z]{3,11}$/.test(p)))];
