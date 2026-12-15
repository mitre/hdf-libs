/**
 * @mitre/hdf-mappings
 *
 * Security framework mappings for the Heimdall Data Format (HDF).
 * Provides CCI↔NIST, OWASP→NIST mappings and NIST control descriptions.
 */

// CCI exports
export {
  getCCIDescription,
  getCCINistMappings,
  getAllCCIIds,
  cciExists,
  getNistCCIMappings,
  nistToCci,
} from './cci/index.js';

export type { CCIItem, CCIMappings, NistCCIMappings } from './cci/types.js';

// NIST exports
export {
  getNISTDescription,
  getAllNISTIds,
  nistExists,
  normalizeNistId,
  getNISTFamily,
  DEFAULT_STATIC_ANALYSIS_NIST_TAGS,
  DEFAULT_REMEDIATION_NIST_TAGS,
  DEFAULT_COMPONENT_MANAGEMENT_NIST_TAGS,
  DEFAULT_CONFIG_MANAGEMENT_NIST_TAGS,
  DEFAULT_NIST_REVISION,
  SUPPORTED_NIST_REVISIONS,
  getCurrentNistRevision,
  setCurrentNistRevision,
  resetNistRevision,
  isNistStrict,
  setNistStrict,
  translateNistControl,
  translateNistControls,
  nistRosterSize,
  nistControlsAtRevision,
  nistControlsFromRev3,
} from './nist/index.js';

export type { NISTDescriptions } from './nist/types.js';
export type { NistControlTranslation, NistCrosswalkRelation } from './nist/index.js';

// OWASP exports
export {
  getOwaspNistMapping,
  getOwaspNistControl,
  getOwaspName,
  getAllOwaspIds,
  owaspExists,
  getAllOwaspMappings,
} from './owasp/index.js';

export type { OwaspNistMapping, OwaspNistMappings } from './owasp/types.js';

// CWE exports
export {
  getCweNistMapping,
  getCweNistControl,
  getCweName,
  getAllCweIds,
  cweExists,
  getAllCweMappings,
} from './cwe/index.js';

export type { CweNistMapping, CweNistMappings } from './cwe/types.js';

// Checkov exports
export {
  getCheckovCciNistMapping,
  checkovCheckExists,
  getAllCheckovCheckIds,
  getCheckovMappingProvenance,
} from './checkov/index.js';

export type {
  CheckovCciNistMapping,
  CheckovCciNistMappings,
  CheckovMappingDataset,
  CheckovMappingProvenance,
} from './checkov/types.js';

// Nessus exports
export {
  getNessusNistControl,
  getNessusPluginFamilyMappings,
  getAllNessusPluginFamilies,
  nessusPluginFamilyExists,
  getAllNessusMappings,
} from './nessus/index.js';

export type { NessusNistMapping, NessusNistMappings } from './nessus/types.js';

// Nikto exports
export {
  getNiktoNistControl,
  getAllNiktoIds,
  niktoExists,
  getAllNiktoMappings,
} from './nikto/index.js';

export type { NiktoNistMappings } from './nikto/types.js';

// ScoutSuite exports
export {
  getScoutsuiteNistMapping,
  getScoutsuiteNistControl,
  getAllScoutsuiteRules,
  scoutsuiteRuleExists,
  getAllScoutsuiteMappings,
} from './scoutsuite/index.js';

export type { ScoutsuiteNistMapping, ScoutsuiteNistMappings } from './scoutsuite/types.js';

// AWS Config exports
export {
  getAwsConfigNistMappingByIdentifier,
  getAwsConfigNistMappingByName,
  getAwsConfigNistControlByIdentifier,
  getAwsConfigNistControlByName,
  getAwsConfigNistControlsBySubstring,
  getAllAwsConfigIdentifiers,
  getAllAwsConfigRuleNames,
  awsConfigIdentifierExists,
  awsConfigRuleNameExists,
  awsConfigMappedRevisions,
  getAllAwsConfigMappings,
  awsConfigSuppressions,
} from './awsconfig/index.js';

export type { AwsConfigNistMapping, AwsConfigNistMappings, AwsConfigSuppression, AwsConfigSuppressions } from './awsconfig/types.js';

// Hipcheck exports
export {
  getHipcheckNistControls,
  hipcheckAnalysisExists,
  getAllHipcheckAnalyses,
  getAllHipcheckMappings,
} from './hipcheck/index.js';

export type { HipcheckNistMapping, HipcheckNistMappings } from './hipcheck/types.js';

// Hadolint exports
export {
  getHadolintNistMapping,
  hadolintRuleExists,
  getAllHadolintRuleIds,
  getHadolintMappingProvenance,
} from './hadolint/index.js';

export type {
  HadolintNistMapping,
  HadolintNistMappings,
  HadolintMappingDataset,
  HadolintMappingProvenance,
} from './hadolint/types.js';

// Control-mapping candidate ingestion exports
export {
  CANDIDATE_SCHEMA,
  CandidateFaultCode,
  UnadjudicatedError,
  resolveNistFromCandidates,
  validateCandidates,
} from './control-mapping/index.js';

export type {
  Candidate,
  CandidateCatalog,
  CandidateCheck,
  CandidateCorpus,
  CandidateFault,
  CandidateScanner,
  CandidateValidation,
} from './control-mapping/index.js';
