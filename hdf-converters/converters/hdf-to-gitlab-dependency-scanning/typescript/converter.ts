/**
 * HDF Results to a GitLab Dependency Scanning report, as ADR-0027 decides. The mapping is
 * shared with the other GitLab security-report exporter in
 * shared/typescript/gitlabreport.ts. Mirrors go/converter.go.
 */
import { exportReport, type Options } from '../../../shared/typescript/gitlabreport.js';
import v1507 from '../schemas/dependency-scanning-report-format-15.0.7.json';
import v1514 from '../schemas/dependency-scanning-report-format-15.1.4.json';
import v1525 from '../schemas/dependency-scanning-report-format-15.2.5.json';

const CONVERTER_NAME = 'hdf-to-gitlab-dependency-scanning';

const SCHEMAS = { '15.0.7': v1507, '15.1.4': v1514, '15.2.5': v1525 };

/** Converts HDF Results JSON to a GitLab Dependency Scanning report. */
export async function convertHdfToGitLabDependencyScanning(input: string, converterVersion = '', options: Options = {}): Promise<string> {
  return exportReport(input, 'dependency_scanning', CONVERTER_NAME, converterVersion, options, SCHEMAS);
}
