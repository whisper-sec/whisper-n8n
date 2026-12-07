// SPDX-License-Identifier: MIT
import pkg from '../../package.json';

/**
 * The headers that identify this node on every request it sends to a Whisper endpoint,
 * so usage can be told apart per integration. The version is the published package
 * version, read from package.json at build time.
 */
export const CLIENT_NAME = 'whisper-n8n';
export const CLIENT_VERSION: string = pkg.version;

export const CLIENT_HEADERS: Record<string, string> = {
	'User-Agent': `${CLIENT_NAME}/${CLIENT_VERSION}`,
	'X-Whisper-Client': CLIENT_NAME,
	'X-Whisper-Client-Version': CLIENT_VERSION,
};
