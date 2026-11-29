// Plano B: quando a ligação direta (WebRTC) entre o controle e a TV não fecha,
// as mensagens passam por um servidor público de mensagens (MQTT sobre WebSocket seguro).
// Tudo vai cifrado com AES-256-GCM. A chave e o nome do canal são derivados do código
// da sala (PBKDF2), então o servidor só vê um canal embaralhado e dados ilegíveis.
(function () {
  const BROKERS = ['wss://broker.emqx.io:8084/mqtt', 'wss://test.mosquitto.org:8081/mqtt'];
  const enc = new TextEncoder(), dec = new TextDecoder();
  const cache = {};

  async function keys(code) {
    code = String(code).toUpperCase();
    if (cache[code]) return cache[code];
    const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey', 'deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: enc.encode('karaoke-em-casa/topic/v1'), iterations: 150000, hash: 'SHA-256' }, base, 128);
    const topic = 'kkc1/' + Array.from(new Uint8Array(bits), b => b.toString(16).padStart(2, '0')).join('');
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode('karaoke-em-casa/key/v1'), iterations: 150000, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    return (cache[code] = { topic, key });
  }
  async function seal(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv); out.set(ct, 12);
    return out;
  }
  async function unseal(key, payload) {
    const u = new Uint8Array(payload);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12));
    return JSON.parse(dec.decode(pt));
  }
  function connect(url, clientId, extra) {
    return mqtt.connect(url, Object.assign({ clientId, clean: true, keepalive: 30, connectTimeout: 10000, reconnectPeriod: 5000 }, extra || {}));
  }
  window.KKRelay = { BROKERS, keys, seal, unseal, connect, available: () => typeof mqtt !== 'undefined' && !!(window.crypto && crypto.subtle) };
})();
