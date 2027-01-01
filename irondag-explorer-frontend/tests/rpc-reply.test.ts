import assert from 'node:assert/strict'
import { test } from 'node:test'
import { rpcReplyText } from '../src/lib/utils.ts'

test('rpcReplyText shows JSON as is and says so when the reply is something else', () => {
  assert.equal(rpcReplyText(200, '{"id":1}'), '{\n  "id": 1\n}')
  assert.equal(rpcReplyText(503, '{"error":{"code":-32000}}'), '{\n  "error": {\n    "code": -32000\n  }\n}')
  assert.equal(rpcReplyText(429, '<html>429</html>'), 'Too many requests. Wait a moment and try again.')
  assert.equal(rpcReplyText(413, '<html>413</html>'), 'The request is too large for this server.')
  assert.equal(rpcReplyText(502, ''), 'The server answered HTTP 502 and no JSON.')
})
