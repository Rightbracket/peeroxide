/**
 * A hyperdht server that leaves the first handshakes it reads unanswered, as
 * a server that sheds a handshake under load does, on a local testnet.
 * peeroxide-dht's handshake_retry test dials it.
 *
 * Usage: node hyperdht-unanswering-server.js [unanswered]
 *
 *   unanswered  how many handshakes to leave unanswered before answering the
 *               rest (default 1), or "all" to answer none.
 *
 * The testnet is a bootstrap node and two reachable nodes, which hold the
 * server's announce and relay handshakes to it. A handshake left unanswered
 * gets nothing back, as hyperdht's router sends nothing when its server has
 * no reply, and leaves no state behind, so a copy that comes later is read
 * as a new handshake.
 *
 * stdout, one JSON object a line:
 *   { "ready": true, "bootstrap": <port>, "serverPort": <port>,
 *     "publicKey": "<hex>" }
 *   { "event": "handshake", "noise": "<sha256 of the client's Noise
 *     message>", "at": <ms since the first handshake>, "relayed": <bool>,
 *     "via": <port>, "answered": <bool> } for each handshake the server
 *     reads, relayed when a node passed it on, via the port of the node that
 *     passed it on, or of the client when none did
 *   { "event": "connection", "remotePublicKey": "<hex>" } for each
 *     connection, on which the server writes "hello from node"
 *
 * It runs until its stdin closes or it is killed.
 */

'use strict'

const crypto = require('crypto')
const DHT = require('hyperdht')
const b4a = require('b4a')

function emit (line) {
  process.stdout.write(JSON.stringify(line) + '\n')
}

async function main () {
  const arg = process.argv[2] || '1'
  let unanswered = arg === 'all' ? Infinity : Number(arg)

  const bootstrap = new DHT({
    ephemeral: false,
    firewalled: false,
    host: '127.0.0.1',
    port: 0,
    bootstrap: []
  })
  await bootstrap.fullyBootstrapped()
  const bsAddr = [{ host: '127.0.0.1', port: bootstrap.address().port }]

  const node1 = new DHT({ ephemeral: false, firewalled: false, host: '127.0.0.1', bootstrap: bsAddr })
  const node2 = new DHT({ ephemeral: false, firewalled: false, host: '127.0.0.1', bootstrap: bsAddr })
  await node1.fullyBootstrapped()
  await node2.fullyBootstrapped()

  const serverDht = new DHT({ host: '127.0.0.1', bootstrap: bsAddr })
  await serverDht.fullyBootstrapped()

  const server = serverDht.createServer()
  // listen() binds the server's handler into the router, so this copy on
  // the instance is the one handshakes reach.
  const onpeerhandshake = server._onpeerhandshake.bind(server)
  let first = null
  server._onpeerhandshake = async (hs, req) => {
    const now = Date.now()
    if (first === null) first = now
    const answered = unanswered <= 0
    if (!answered) unanswered--
    emit({
      event: 'handshake',
      noise: crypto.createHash('sha256').update(hs.noise).digest('hex'),
      at: now - first,
      relayed: !!hs.peerAddress,
      via: req.from.port,
      answered
    })
    return answered ? onpeerhandshake(hs, req) : null
  }

  server.on('connection', (socket) => {
    socket.on('error', () => {})
    socket.write(b4a.from('hello from node'))
    emit({ event: 'connection', remotePublicKey: b4a.toString(socket.remotePublicKey, 'hex') })
  })

  const keyPair = DHT.keyPair()
  await server.listen(keyPair)

  emit({
    ready: true,
    bootstrap: bsAddr[0].port,
    serverPort: serverDht.address().port,
    publicKey: b4a.toString(keyPair.publicKey, 'hex')
  })

  const shutdown = async () => {
    try { await serverDht.destroy() } catch (_) {}
    try { await node2.destroy() } catch (_) {}
    try { await node1.destroy() } catch (_) {}
    try { await bootstrap.destroy() } catch (_) {}
    process.exit(0)
  }
  process.stdin.on('end', shutdown)
  process.stdin.resume()
  process.on('SIGTERM', shutdown)
}

main().catch((err) => {
  process.stderr.write((err && err.stack) || String(err))
  process.stderr.write('\n')
  process.exit(1)
})
