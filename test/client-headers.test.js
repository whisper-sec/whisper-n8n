// SPDX-License-Identifier: MIT
// Every request the node sends carries the client identification headers.
// Runs against the built node in dist/ (npm test builds first).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Whisper } = require('../dist/nodes/Whisper/Whisper.node.js');
const { WhisperApi } = require('../dist/credentials/WhisperApi.credentials.js');
const { version } = require('../package.json');

const OK_ROW = {
	columns: ['op', 'ok', 'status', 'result', 'error', 'retry_after', 'elapsed_ms'],
	rows: [{ op: 'list', ok: true, status: 200, result: { columns: ['agent'], rows: [['a1']] }, error: null }],
};

function ctx(params, seen) {
	return {
		getInputData: () => [{ json: {} }],
		getNodeParameter: (name, _i, fallback) => (name in params ? params[name] : fallback),
		getNode: () => ({ name: 'Whisper', type: 'n8n-nodes-whisper.whisper', typeVersion: 1, parameters: {} }),
		getCredentials: async () => ({ apiKey: 'redacted' }),
		continueOnFail: () => false,
		helpers: {
			httpRequestWithAuthentication: async (_cred, options) => {
				seen.push(options);
				return options.url.endsWith('/gallery/run') ? 'event: done\ndata: {}\n\n' : OK_ROW;
			},
			httpRequest: async (options) => {
				seen.push(options);
				return {};
			},
		},
	};
}

function assertIdentified(headers) {
	assert.equal(headers['User-Agent'], `whisper-n8n/${version}`);
	assert.equal(headers['X-Whisper-Client'], 'whisper-n8n');
	assert.equal(headers['X-Whisper-Client-Version'], version);
}

async function sent(params) {
	const seen = [];
	await new Whisper().execute.call(ctx(params, seen));
	assert.equal(seen.length, 1);
	return seen[0].headers;
}

test('a keyed control request is identified', async () => {
	assertIdentified(await sent({ resource: 'control', operation: 'list' }));
});

test('a Cypher request is identified', async () => {
	assertIdentified(await sent({ resource: 'graph', operation: 'runCypher', cypher: 'RETURN 1' }));
});

test('a flow recipe request is identified', async () => {
	assertIdentified(await sent({ resource: 'graph', operation: 'attack-path' }));
});

test('a keyless RDAP request is identified', async () => {
	assertIdentified(await sent({ resource: 'control', operation: 'rdap', address: '2a04:2a01::1' }));
});

test('a keyless verify request is identified', async () => {
	assertIdentified(await sent({ resource: 'control', operation: 'verify', address: '2a04:2a01::1' }));
});

test('the credential test request is identified', () => {
	assertIdentified(new WhisperApi().test.request.headers);
});
