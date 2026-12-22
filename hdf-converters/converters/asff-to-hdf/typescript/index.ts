export { convertAsffToHdf } from './converter.js';
// asffFingerprint is deliberately NOT re-exported here. Fingerprints reach
// consumers through registerAllFingerprints on the ./detect subpath, not through
// a converter's own index: this was the only one of 65 converters to re-export
// its fingerprint, and the name reached no published path.
