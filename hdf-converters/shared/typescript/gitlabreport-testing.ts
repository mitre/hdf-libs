/**
 * Test support for the hdf-to-gitlab-* goldens. Mirrors the Go goldens'
 * requireWritten.
 */
import { EmptyReportError } from './gitlabreport.js';

/**
 * The report an export wrote: its result when findings are expected, else the
 * report its EmptyReportError carries, since every such golden skips failed
 * findings it could not write.
 */
export async function writtenReport(exported: Promise<string>, findings: number): Promise<string> {
  if (findings > 0) return exported;
  const e: unknown = await exported.then(() => undefined, (err: unknown) => err);
  if (!(e instanceof EmptyReportError)) throw new Error(`expected an EmptyReportError, got ${String(e)}`);
  return e.output;
}
