import { x25519, nueva, publica, codigo, leerReto, b64 } from './llave.js';
const h = t => Uint8Array.from(t.match(/../g), x => parseInt(x, 16)), H = b => Buffer.from(b).toString('hex');
const ok = H(x25519(h('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'), h('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'))) === 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552';
console.log('RFC 7748', ok); if (!ok) process.exit(1);
const L = 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH';
console.log(nueva().length, await publica(L), await codigo(L, { pub: await publica('ZZZZ'), programa: 'PartPOS', empresa: 'Repuestos Ñandú' }));
