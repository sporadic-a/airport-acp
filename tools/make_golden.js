// Regenerates tests/test_acp3_golden.json from node-acp's own code, using fixed inputs.
// Usage: node tools/make_golden.js [path/to/node-acp] > tests/test_acp3_golden.json
// Default path is the node-acp install in the airport-connect folder.
const M = (process.argv[2] || '/src/airport-connect/node-acp/localnode/lib/node_modules/node-acp') + '/';
const srp = require(M + 'node_modules/fast-srp-hap');
const cfl = require(M + 'dist/lib/cflbinary').default;
const { ClientEncryption, ServerEncryption } = require(M + 'dist/lib/session');
const params = srp.params[1536];
const fill = (n, b) => Buffer.alloc(n, b);
const salt = fill(16, 0x11), a = fill(24, 0x22), b = fill(32, 0x33);
const I = Buffer.from('admin'), P = Buffer.from('S3cret!pw');
const server = new srp.Server(params, salt, I, P, b);
const B = server.computeB();
const client = new srp.Client(params, salt, I, P, a);
client.setB(B);
const A = client.computeA(), M1 = client.computeM1(), K = client.computeK();
server.setA(A); const M2 = server.computeM2();
const civ = fill(16, 0x44), siv = fill(16, 0x55);
const ce = new ClientEncryption(K, civ, siv), se = new ServerEncryption(K, civ, siv);
const msg = Buffer.from('the quick brown fox jumps over the lazy dog, twice: the quick brown fox');
const c2s = Buffer.concat([ce.encrypt(msg.slice(0, 7)), ce.encrypt(msg.slice(7))]);
const s2c = se.encrypt(msg);
const hex = x => Buffer.from(x).toString('hex');
console.log(JSON.stringify({
  N: params.N.toString(16), g: params.g.toString(16),
  salt: hex(salt), a: hex(a), B: hex(B), A: hex(A), M1: hex(M1), K: hex(K), M2: hex(M2),
  civ: hex(civ), siv: hex(siv), msg: hex(msg), c2s: hex(c2s), s2c: hex(s2c),
  cfl_stage1: hex(cfl.compose({ state: 1, username: 'admin' })),
  cfl_stage3: hex(cfl.compose({ iv: civ, publicKey: A, state: 3, response: M1 })),
  cfl_stage2: hex(cfl.compose({ salt, generator: params.g.toBuffer(true), publicKey: B, modulus: params.N.toBuffer(true) })),
}, null, 1));
