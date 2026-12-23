/**
 * HDF Results to a GitLab Code Quality report, as ADR-0027 §8 decides. The
 * mapping is shared with the security-report exporters in
 * shared/typescript/gitlabreport.ts. Mirrors go/converter.go.
 */
import { exportCodeQuality, type Options } from '../../../shared/typescript/gitlabreport.js';

const CONVERTER_NAME = 'hdf-to-gitlab-codequality';

/** HDF Results JSON to a GitLab Code Quality report; options.version must be unset. */
export async function convertHdfToGitLabCodeQuality(input: string, options: Options = {}): Promise<string> {
  return exportCodeQuality(input, CONVERTER_NAME, options);
}
