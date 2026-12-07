// Llave de PRESIONLAB: X25519 (RFC 7748) + HMAC-SHA256 → código de 8 números. Sin nada secreto aquí.
const P = 2n ** 255n - 19n, mod = a => ((a % P) + P) % P;
const pot = (b, e) => { let r = 1n; for (b = mod(b); e > 0n; e >>= 1n, b = b * b % P) if (e & 1n) r = r * b % P; return r; };
const num = b => b.reduceRight((n, x) => (n << 8n) | BigInt(x), 0n);
const bytes = n => Uint8Array.from({ length: 32 }, () => { const x = Number(n & 255n); n >>= 8n; return x; });
export function x25519(k, u) {
  k = k.slice(); k[0] &= 248; k[31] = (k[31] & 127) | 64; u = u.slice(); u[31] &= 127;
  const K = num(k), x1 = mod(num(u)); let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, s = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const b = (K >> t) & 1n; if (s ^ b) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; } s = b;
    const A = x2 + z2, B = mod(x2 - z2), AA = A * A % P, BB = B * B % P, E = mod(AA - BB), D = mod(x3 - z3) * A % P, C = (x3 + z3) * B % P;
    x3 = pot(D + C, 2n); z3 = x1 * pot(D - C, 2n) % P; x2 = AA * BB % P; z2 = E * (AA + 121665n * E) % P;
  }
  if (s) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  return bytes(x2 * pot(z2, P - 2n) % P);
}
export const b64 = b => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const deB64 = t => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const texto = new TextEncoder();
const ABC = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
/** 32 letras al azar (más de 158 bits). Se guarda en el administrador de contraseñas. */
export function nueva() {
  let r = ''; while (r.length < 32) for (const x of crypto.getRandomValues(new Uint8Array(64))) if (x < 248 && r.length < 32) r += ABC[x % 31];
  return r.match(/.{4}/g).join('-');
}
export const limpia = l => l.toUpperCase().replace(/[^A-Z0-9]/g, '');
const privada = async l => new Uint8Array(await crypto.subtle.digest('SHA-256', texto.encode('presionlab-llave-1:' + limpia(l))));
export const publica = async l => b64(x25519(await privada(l), Uint8Array.from({ length: 32 }, (_, i) => i ? 0 : 9)));
/** Lee el reto del QR: #1.<llave de la pantalla>.<programa>.<empresa> */
export function leerReto(t) {
  const p = t.trim().split('#').pop().split('.');
  if (p.length !== 4 || p[0] !== '1') throw new Error('Eso no es un QR de PRESIONLAB');
  const d = x => new TextDecoder().decode(deB64(x));
  const r = { pub: p[1], programa: d(p[2]), empresa: d(p[3]) };
  if (deB64(r.pub).length !== 32) throw new Error('El QR está incompleto');
  return r;
}
export async function codigo(llave, r) {
  const s = x25519(await privada(llave), deB64(r.pub));
  if (s.every(x => !x)) throw new Error('QR no válido');
  const k = await crypto.subtle.importKey('raw', s, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, texto.encode(`presionlab-llave-1|${r.programa}|${r.empresa}|${r.pub}`)));
  return String(h.slice(0, 8).reduce((n, x) => (n << 8n) | BigInt(x), 0n) % 100000000n).padStart(8, '0');
}
