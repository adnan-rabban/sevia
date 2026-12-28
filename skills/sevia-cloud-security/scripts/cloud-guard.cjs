/**
 * cloud-guard.cjs (sevia v2.2.1)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency cloud, Kubernetes, container, IaC, and CI/CD
 * attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node cloud-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]
 *   node cloud-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]
 *   node cloud-guard.cjs self-test
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'coverage',
  '.terraform',
  '.terragrunt-cache',
  '.pulumi',
  'cdk.out',
  'Pods',
  'DerivedData',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  '.dart_tool',
  '.gradle',
]);
const BUILD_OUTPUT_DIRS = new Set(['dist', 'build', 'out', 'target', 'bin', 'obj']);
const PROJECT_MANIFEST_NAMES = new Set([
  'package.json',
  'Cargo.toml',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'settings.gradle',
  'settings.gradle.kts',
  'pyproject.toml',
  'setup.py',
  'go.mod',
  'composer.json',
  'CMakeLists.txt',
  'Makefile',
  'pubspec.yaml',
  'tsconfig.json',
  'build.sbt',
  'Chart.yaml',
  'Pulumi.yaml',
  'Pulumi.yml',
  'cdk.json',
  'terragrunt.hcl',
  'kustomization.yaml',
  'kustomization.yml',
  'serverless.yml',
  'serverless.yaml',
  'samconfig.toml',
]);
function isProjectManifestEntry(entry) {
  if (PROJECT_MANIFEST_NAMES.has(entry.name)) return true;
  if (entry.isFile() && /\.(?:tf|bicep|csproj|fsproj|vbproj|sln|wixproj)$/i.test(entry.name)) return true;
  if (entry.isDirectory() && /\.(?:xcodeproj|xcworkspace)$/i.test(entry.name)) return true;
  return false;
}

const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_LINE_LENGTH = 4096;
const DEFAULT_MAX_FILES = 15000;

const CODE_EXTS = new Set(['.tf', '.tfvars', '.hcl', '.bicep', '.yml', '.yaml', '.json', '.dockerfile', '.rego']);
const HCL_EXTS = new Set(['.tf', '.tfvars', '.hcl']);
const YAML_EXTS = new Set(['.yml', '.yaml']);
const BACKTICK_MULTILINE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.go']);
const C_STYLE_COMMENT_EXTS = new Set([
  '.tf',
  '.tfvars',
  '.hcl',
  '.bicep',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.json5',
  '.rs',
  '.cs',
  '.c',
  '.cpp',
  '.h',
  '.hpp',
  '.swift',
  '.go',
  '.java',
  '.kt',
  '.dart',
]);
const HASH_COMMENT_EXTS = new Set(['.yml', '.yaml', '.dockerfile', '.rego']);

const GHA_WORKFLOW_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const GITLAB_CI_RE = /(?:^|\/)\.gitlab-ci\.ya?ml$/i;
const COMPOSE_FILE_RE = /^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$/i;
const DOCKERFILE_RE = /^(?:Dockerfile(?:\.[a-z0-9_-]+)?|[^/]+\.dockerfile)$/i;
const SERVERLESS_SAM_RE = /^(?:serverless\.ya?ml|samconfig\.toml)$/i;
const TFSTATE_FILE_RE = /\.tfstate(?:\.backup)?$/i;
const CLOUD_YAML_K8S_RE = /\bapiVersion\s*:/;
const K8S_RBAC_KIND_RE = /^\s*kind\s*:\s*(?:ClusterRole|Role)\b/m;
const K8S_BINDING_KIND_RE = /^\s*kind\s*:\s*(?:ClusterRoleBinding|RoleBinding)\b/m;
const K8S_SECRET_KIND_RE = /^\s*kind\s*:\s*Secret\b/m;
const K8S_ENCRYPTED_SECRET_RE = /^\s*(?:sops|encryptedData)\s*:/m;
const ARGOCD_PROJECT_KIND_RE = /^\s*kind\s*:\s*AppProject\b/m;
const K8S_WORKLOAD_OR_POLICY_KIND_RE =
  /^\s*kind\s*:\s*(?:Deployment|DaemonSet|StatefulSet|Pod|Job|CronJob|ReplicaSet|ClusterRole|ClusterRoleBinding|Role|RoleBinding|Secret|Ingress|HTTPRoute|Gateway|ReferenceGrant|NetworkPolicy|ServiceAccount|Application|ApplicationSet|AppProject|Kustomization|HelmRelease|ClusterPolicy|Policy|PolicyException|ValidatingAdmissionPolicy|ExternalSecret|SecretStore)\b/m;
const CFN_TEMPLATE_RE = /^\s*(?:AWSTemplateFormatVersion|Resources)\s*:/m;
const SENSITIVE_ADMIN_DB_PORT_SET = new Set([22, 3389, 5432, 3306, 6379, 27017, 9200, 2375, 2376, 6443]);

const TEST_DIR_RE = /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|\.tftest\.hcl$|_test\.(?:tf|go|rs|py)$)/i;
const BINARY_CREDENTIAL_EXTS = new Set(['.p12', '.pfx', '.jks', '.keystore', '.kdbx']);
const SENSITIVE_CREDENTIAL_EXTS = new Set(['.pem', '.key']);
const SENSITIVE_CREDENTIAL_BASENAME_RE =
  /^(?:credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials|service[-_]?account(?:[._-][a-z0-9_-]+)?\.json|gcp[-_]?credentials(?:[._-][a-z0-9_-]+)?\.json|firebase[-_]?adminsdk(?:[._-][a-z0-9_-]+)?\.json)$/i;
const ENV_TEMPLATE_FILE_RE = /\.(?:example|sample|template|dist)$/i;
const CLOUD_CREDENTIAL_TEXT_BASENAME_RE = /^(?:credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials)$/i;

function isBinaryCredentialFile(ext) {
  return BINARY_CREDENTIAL_EXTS.has(ext);
}

function isSensitiveCredentialFile(ext, base) {
  if (SENSITIVE_CREDENTIAL_EXTS.has(ext)) return true;
  if (SENSITIVE_CREDENTIAL_BASENAME_RE.test(base)) return true;
  if (base.startsWith('.env') && !ENV_TEMPLATE_FILE_RE.test(base)) return true;
  return false;
}

function isCloudCredentialTextFile(ext, base) {
  return SENSITIVE_CREDENTIAL_EXTS.has(ext) || CLOUD_CREDENTIAL_TEXT_BASENAME_RE.test(base);
}

const RED_FLAGS_NOTE =
  'Heuristic single-line and bounded-block IaC/K8s/CI pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding cloud context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for full IaC policy engines (trivy/checkov/conftest) or live cloud posture checks.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'cloud_iam_or_identity',
    regex:
      /\b(?:aws_iam_[a-z0-9_]+|AssumeRole(?:WithWebIdentity)?|metadata_options|http_tokens|disable-legacy-endpoints|google_(?:project|folder|organization|storage_bucket)_iam[a-z0-9_]*|google_service_account[a-z0-9_]*|azurerm_role_assignment|aws_kms_key|enable_key_rotation|aws_secretsmanager_secret[a-z0-9_]*|ExternalSecret|SecretStore)\b/,
  },
  {
    type: 'cloud_network_or_storage',
    regex:
      /\b(?:aws_s3_bucket[a-z0-9_]*|google_storage_bucket[a-z0-9_]*|azurerm_storage_account[a-z0-9_]*|aws_(?:vpc_)?security_group[a-z0-9_]*|google_compute_firewall|azurerm_network_security_[a-z0-9_]+|aws_db_instance|aws_rds_cluster|aws_eks_cluster|aws_cloudtrail|aws_lambda_function_url|FunctionUrlConfig|allowBlobPublicAccess|supportsHttpsTrafficOnly|publicly_accessible|storage_encrypted)\b/,
  },
  {
    type: 'k8s_or_container_workload',
    regex:
      /\b(?:securityContext|hostNetwork|hostPID|hostIPC|hostPath|allowPrivilegeEscalation|runAsNonRoot|runAsUser|automountServiceAccountToken|seccompProfile|ClusterRole|ClusterRoleBinding|RoleBinding|cluster-admin|NetworkPolicy|HTTPRoute|ReferenceGrant|ValidatingAdmissionPolicy|ClusterPolicy|PolicyException|docker\.sock|network_mode|cap_add|privileged)\b|^\s*(?:FROM|ADD|USER)\s+/,
  },
  {
    type: 'iac_state_or_module',
    regex:
      /^\s*(?:terraform|backend|encryption|module|ephemeral|provider)\b|\blocal-exec\b|\bpassword_wo\b|\bbastion_host_key\b|\bsensitive\s*=/,
  },
  {
    type: 'cicd_or_gitops_pipeline',
    regex:
      /\b(?:pull_request_target|workflow_run|github\.event\.[a-z0-9_.]+|DOCKER_TLS_CERTDIR|docker:dind|AppProject|ApplicationSet|clusterResourceWhitelist|namespaceResourceWhitelist|HelmRelease|Kustomization|id-token|runs-on|serviceAccountName)\b|^\s*(?:permissions|uses|include)\s*:/,
  },
];

function isDockerfileName(base) {
  return DOCKERFILE_RE.test(base);
}

function isCloudYamlOrJson(ext) {
  return YAML_EXTS.has(ext) || ext === '.json' || HCL_EXTS.has(ext) || ext === '.bicep';
}

function findEnclosingBlockBounds(codeLines, idx, maxBack = 16, maxFwd = 16) {
  let start = Math.max(0, idx - maxBack);
  for (let i = idx - 1; i >= start; i--) {
    const t = codeLines[i].trim();
    if (/^(?:resource|data|module|statement|condition|backend|ingress|egress|vpc_config|security_rule)\b.*\{/.test(t)) {
      start = i;
      break;
    }
    if (/^-\s*(?:Sid|Effect|Action)\s*:/i.test(t) || /^\{\s*$/.test(t)) {
      start = i;
      break;
    }
    if (/^\}\s*,?\s*$/.test(t) && i < idx - 1) {
      start = i + 1;
      break;
    }
  }
  let end = Math.min(codeLines.length - 1, idx + maxFwd);
  for (let i = idx + 1; i <= end; i++) {
    const t = codeLines[i].trim();
    if (/^(?:resource|data|module|statement|condition|backend|ingress|egress|vpc_config|security_rule)\b.*\{/.test(t)) {
      end = i - 1;
      break;
    }
    if (/^-\s*(?:Sid|Effect)\s*:/i.test(t)) {
      end = i - 1;
      break;
    }
    if (/^\}\s*,?\s*$/.test(t)) {
      end = i;
      break;
    }
  }
  return { start, end };
}

function isWildcardIamStatementAllow(codeLines, idx) {
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 10, 12);
  const block = codeLines.slice(start, end + 1).join('\n');
  // Explicit Deny statements (e.g. TLS-only deny policy) are safe controls, never admin wildcards
  if (/(?:["']?Effect["']?\s*[:=]\s*["']Deny["']|effect\s*=\s*["']Deny["'])/i.test(block)) {
    return false;
  }
  // Must also pair wildcard Action with wildcard Resource in the same statement
  return /(?:["']?Resource["']?\s*[:=]\s*(?:\[\s*)?["']\*["']|\bresources\s*=\s*\[\s*["']\*["'])/i.test(block);
}

function isSensitivePortOpenIngress(codeLines, idx) {
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 16, 16);
  const block = codeLines.slice(start, end + 1).join('\n');
  // Never flag outbound/egress rules, explicit Deny rules, or EKS public_access_cidrs (handled by its own rule)
  if (
    /\begress\s*\{|\btype\s*=\s*["']egress["']|\bdirection\s*=\s*["'](?:Outbound|EGRESS)["']|\bpublic_access_cidrs\b|\bdeny\s*\{|\baccess\s*[:=]\s*["']Deny["']|\brule_action\s*[:=]\s*["']deny["']|\bAction\s*[:=]\s*["']Deny["']/i.test(
      block
    )
  ) {
    return false;
  }
  // Must look like an ingress/firewall/NSG/SG block
  if (
    !/\b(?:ingress|aws_security_group|aws_vpc_security_group_ingress_rule|aws_security_group_rule|google_compute_firewall|azurerm_network_security_rule|security_rule|from_port|to_port|destination_port_ranges?|ports|IpProtocol|CidrIp)\b/i.test(
      block
    )
  ) {
    return false;
  }
  // Check explicit all-ports / wildcard port exposure
  if (
    /\bdestination_port_ranges?\s*[:=]\s*(?:\[[^\]]*)?["']\*["']|\bprotocol\s*=\s*["'](?:-1|all)["']|\bip_protocol\s*=\s*["']-1["']/i.test(
      block
    )
  ) {
    return true;
  }
  const hasSensitiveRange = (lo, hi) => {
    if (!Number.isInteger(lo) || !Number.isInteger(hi) || hi < lo) return false;
    if (lo === 0 && (hi === 0 || hi >= 65535)) return true;
    for (const p of SENSITIVE_ADMIN_DB_PORT_SET) {
      if (p >= lo && p <= hi) return true;
    }
    return false;
  };
  const fromMatch = /\b(?:from_port|FromPort)\s*[:=]\s*(\d+)/i.exec(block);
  const toMatch = /\b(?:to_port|ToPort)\s*[:=]\s*(\d+)/i.exec(block);
  if (fromMatch && toMatch) {
    return hasSensitiveRange(Number(fromMatch[1]), Number(toMatch[1]));
  }
  // Check bracketed port lists (GCP `ports = ["80", "22"]`, Azure `destination_port_ranges = ["80", "3389-3390"]`)
  const listMatches = [...block.matchAll(/\b(?:ports?|destination_port_ranges?)\s*[:=]\s*\[([^\]]+)\]/gi)];
  for (const lm of listMatches) {
    const tokenMatches = [...lm[1].matchAll(/(\d{1,5})(?:\s*-\s*(\d{1,5}))?/g)];
    for (const tm of tokenMatches) {
      const lo = Number(tm[1]);
      const hi = tm[2] ? Number(tm[2]) : lo;
      if (hasSensitiveRange(lo, hi)) return true;
    }
  }
  // Check scalar port/range values (Azure `destination_port_range = "3389"` or CFN `FromPort: 22`)
  const portMatches = [
    ...block.matchAll(/\b(?:ports?|destination_port_range|FromPort|ToPort)\s*[:=]\s*["']?(\d{1,5})(?:\s*-\s*(\d{1,5}))?["']?/gi),
  ];
  for (const pm of portMatches) {
    const lo = Number(pm[1]);
    const hi = pm[2] ? Number(pm[2]) : lo;
    if (hasSensitiveRange(lo, hi)) return true;
  }
  return false;
}

function hasYamlListMatch(codeLines, idx, itemRegex, maxLines = 6) {
  const baseIndent = codeLines[idx].search(/\S/);
  if (itemRegex.test(codeLines[idx])) return true;
  for (let look = idx + 1; look < Math.min(codeLines.length, idx + 1 + maxLines); look++) {
    const line = codeLines[look];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent <= baseIndent && !line.trim().startsWith('-')) return false;
    if (indent < baseIndent) return false;
    if (itemRegex.test(line)) return true;
  }
  return false;
}

function hasArgoCdWildcardWhitelist(codeLines, idx) {
  const baseIndent = codeLines[idx].search(/\S/);
  let sawWildcardGroup = false;
  let sawWildcardKind = false;
  for (let look = idx; look < Math.min(codeLines.length, idx + 10); look++) {
    const line = codeLines[look];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (look > idx && indent <= baseIndent && !line.trim().startsWith('-')) break;
    if (/\bgroup\s*:\s*['"]\*['"]/.test(line)) sawWildcardGroup = true;
    if (/\bkind\s*:\s*['"]\*['"]/.test(line)) sawWildcardKind = true;
    if (sawWildcardGroup && sawWildcardKind) return true;
  }
  return false;
}

function hasUnconfinedSeccomp(codeLines, idx) {
  if (/\b(?:seccomp|apparmor)\s*:\s*unconfined\b/i.test(codeLines[idx])) return true;
  const baseIndent = codeLines[idx].search(/\S/);
  for (let look = idx; look < Math.min(codeLines.length, idx + 4); look++) {
    const line = codeLines[look];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (look > idx && indent <= baseIndent) return false;
    if (/\btype\s*:\s*['"]?Unconfined['"]?\b/i.test(line)) return true;
  }
  return false;
}

function isInsideYamlParentKey(codeLines, idx, parentRe, maxBack = 8) {
  const curIndent = codeLines[idx].search(/\S/);
  if (curIndent < 0) return false;
  for (let i = idx - 1; i >= Math.max(0, idx - maxBack); i--) {
    const line = codeLines[i];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent < curIndent) {
      return parentRe.test(line);
    }
  }
  return false;
}

function isSensitiveHostPathLine(codeLines, idx, match) {
  if (/\/var\/run\/docker\.sock\b/.test(match[1])) return false;
  if (/\bhostPath\s*:/.test(codeLines[idx])) return true;
  return isInsideYamlParentKey(codeLines, idx, /^\s*(?:-\s*)?hostPath\s*:/, 8);
}

function isInsideGhaRunBlock(codeLines, idx) {
  if (/^\s*(?:-\s*)?run\s*:/.test(codeLines[idx])) return true;
  const curIndent = codeLines[idx].search(/\S/);
  if (curIndent < 0) return false;
  let minIndent = curIndent;
  for (let i = idx - 1; i >= Math.max(0, idx - 40); i--) {
    const line = codeLines[i];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent < minIndent) {
      minIndent = indent;
      if (/^\s*(?:-\s*)?run\s*:\s*[|>][+-]?\s*$/.test(line)) return true;
      if (
        /^\s*(?:-\s*)?(?:env|with|steps|jobs|uses|name|if|id|shell|working-directory|continue-on-error|timeout-minutes|outputs|inputs|permissions|on)\s*:/i.test(
          line
        )
      ) {
        return false;
      }
    }
  }
  return false;
}

function isInsideLambdaUrlContext(codeLines, idx) {
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 16, 16);
  const block = codeLines.slice(start, end + 1).join('\n');
  return /\b(?:aws_lambda_function_url|AWS::Lambda::Url|FunctionUrlConfig|TargetFunctionArn|function_name)\b/i.test(block);
}

const OIDC_WILDCARD_SUB_VALUE_RE = /["'](?:\*|repo:\*|repo:[^"'\s/]+\/\*|repo:[^"'\s/]+\/[^"'\s/:]+:\*)["']/;

function hasOidcWildcardSub(codeLines, idx) {
  const curLine = codeLines[idx];
  const inlineAssign = /["']?token\.actions\.githubusercontent\.com:sub["']?\s*[:=]\s*(.+)$/.exec(curLine);
  if (inlineAssign && !/^\[\s*$/.test(inlineAssign[1].trim())) {
    if (!OIDC_WILDCARD_SUB_VALUE_RE.test(inlineAssign[1])) return false;
    const { start, end } = findEnclosingBlockBounds(codeLines, idx, 10, 10);
    const stmt = codeLines.slice(start, end + 1).join('\n');
    if (/(?:["']?Effect["']?\s*[:=]\s*["']Deny["']|effect\s*=\s*["']Deny["'])/i.test(stmt)) return false;
    return true;
  }
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 4, 6);
  const block = codeLines.slice(start, end + 1).join('\n');
  if (!OIDC_WILDCARD_SUB_VALUE_RE.test(block)) return false;
  const { start: sStart, end: sEnd } = findEnclosingBlockBounds(codeLines, start, 10, 10);
  const stmt = codeLines.slice(sStart, sEnd + 1).join('\n');
  if (/(?:["']?Effect["']?\s*[:=]\s*["']Deny["']|effect\s*=\s*["']Deny["'])/i.test(stmt)) return false;
  return true;
}

function isCloudStorageEncryptionContext(codeLines, idx, match) {
  if (/^(?:storage_encrypted|StorageEncrypted)\b/.test(match[0])) return true;
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 16, 16);
  const block = codeLines.slice(start, end + 1).join('\n');
  return /\b(?:aws_ebs_volume|aws_efs_file_system|aws_db_instance|aws_rds_cluster|aws_docdb|aws_neptune|aws_elasticache|aws_launch_template|ebs_block_device|root_block_device|AWS::EC2::Volume|AWS::EFS::FileSystem|AWS::RDS::|block_device_mappings|volume_size|volume_type|kms_key_id)\b/i.test(
    block
  );
}

function isUnencryptedTfBackend(codeLines, idx) {
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 16, 16);
  const block = codeLines.slice(start, end + 1).join('\n');
  return /\bbackend\s+["']s3["']|\bremote_state\b/i.test(block);
}

function isUnrotatedKmsOrNoKvPurge(codeLines, idx, match) {
  const { start, end } = findEnclosingBlockBounds(codeLines, idx, 16, 16);
  const block = codeLines.slice(start, end + 1).join('\n');
  if (/^enable_key_rotation\b/.test(match[0])) {
    return /\baws_kms_key\b/.test(block);
  }
  return /\bazurerm_key_vault\b|Microsoft\.KeyVault\/vaults/i.test(block);
}

function isNonEmptyK8sSecretData(codeLines, idx) {
  const cur = codeLines[idx];
  if (/^\s*(?:data|stringData)\s*:\s*\{\s*\}\s*$/.test(cur)) return false;
  if (/^\s*(?:data|stringData)\s*:\s*\{[^}]+\}/.test(cur)) return true;
  const baseIndent = cur.search(/\S/);
  for (let look = idx + 1; look < Math.min(codeLines.length, idx + 8); look++) {
    const line = codeLines[look];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent <= baseIndent) return false;
    if (/^\s*[A-Za-z0-9_.-]+\s*:/.test(line)) return true;
  }
  return false;
}

const AWS_DOC_EXAMPLE_KEY_RE = /^A(?:KI|SI)A(?:[0-9A-Z]{9}EXAMPLE|([0-9A-Z])\1{15})$/;
const AWS_DOC_EXAMPLE_SECRET = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY';
const CLOUD_PLACEHOLDER_SECRET_RE = /^(?:<[^>]+>|\$\{[^}]+\}|REDACTED|CHANGE[-_]?ME|YOUR[-_]?SECRET|\*{4,}|X{8,}|0{8,})$/i;

function isCloudHardcodedProviderSecret(_codeLines, _idx, match) {
  const full = match[0];
  if (AWS_DOC_EXAMPLE_KEY_RE.test(full)) return false;
  const captured = match[1] ?? match[2];
  if (captured !== undefined) {
    const val = captured.trim().replace(/^['"]|['"]$/g, '');
    if (val === AWS_DOC_EXAMPLE_SECRET || CLOUD_PLACEHOLDER_SECRET_RE.test(val)) return false;
  }
  return true;
}

function isDockerfileLatestOrFinalRoot(codeLines, idx, match) {
  if (/^\s*FROM\b/i.test(match[0])) return true;
  // For USER root / USER 0: only flag when it remains the final USER directive of the final build stage
  for (let i = idx + 1; i < codeLines.length; i++) {
    const line = codeLines[i];
    if (!line || !line.trim()) continue;
    if (/^\s*FROM\s+/i.test(line)) return false;
    const userMatch = /^\s*USER\s+(\S+)/i.exec(line);
    if (userMatch && !/^(?:root(?::\S+)?|0(?::\S+)?)$/i.test(userMatch[1])) {
      return false;
    }
  }
  return true;
}

const RED_FLAG_RULES = [
  {
    id: 'cloud_iam_wildcard_admin',
    rule: 'CLD-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /(?:["']?Action["']?\s*[:=]\s*(?:\[\s*)?["']\*["']|\bactions\s*=\s*\[\s*["']\*["'])/,
    customCheck: (codeLines, idx) => isWildcardIamStatementAllow(codeLines, idx),
    message: 'Cloud IAM policy grants wildcard Action "*" on Resource "*" (enforce least-privilege actions and resource ARNs)',
  },
  {
    id: 'cloud_iam_admin_policy_attach',
    rule: 'CLD-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /arn:aws:iam::aws:policy\/AdministratorAccess|\brole\s*[:=]\s*["']roles\/(?:owner|editor)["']/,
    message: 'Workload/IaC attaches AdministratorAccess or GCP primitive roles/owner|roles/editor (use scoped least-privilege roles)',
  },
  {
    id: 'cloud_legacy_metadata_imds_enabled',
    rule: 'CLD-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex:
      /\b(?:http_tokens|HttpTokens)\s*[:=]\s*["']?optional["']?\b|["']?disable-legacy-endpoints["']?\s*[:=]\s*["']?false["']?\b/i,
    message:
      'Cloud VM/K8s node allows legacy IMDSv1 (http_tokens = "optional") or GCP legacy metadata (disable-legacy-endpoints = "false"); enforce IMDSv2 / modern metadata',
  },
  {
    id: 'tf_s3_public_acl_or_access_block_disabled',
    rule: 'CLD-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex:
      /\b(?:acl|AccessControl)\s*[:=]\s*["']?(?:public-read|public-read-write|authenticated-read|PublicRead|PublicReadWrite|AuthenticatedRead)["']?\b|\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets|BlockPublicAcls|BlockPublicPolicy|IgnorePublicAcls|RestrictPublicBuckets)\s*[:=]\s*false\b/,
    message:
      'S3 bucket sets public ACL or disables Public Access Block controls (disable ACLs and set all four public-access-block flags to true)',
  },
  {
    id: 'tf_storage_unencrypted',
    rule: 'CLD-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /\b(?:storage_encrypted|StorageEncrypted|encrypted|Encrypted)\s*[:=]\s*false\b/,
    customCheck: (codeLines, idx, match) => isCloudStorageEncryptionContext(codeLines, idx, match),
    message: 'Cloud database or block volume disables encryption at rest (set storage_encrypted/encrypted = true with KMS CMEK)',
  },
  {
    id: 'tf_gcp_public_iam_member',
    rule: 'CLD-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /["'](?:allUsers|allAuthenticatedUsers)["']/,
    message: 'GCP IAM binding grants access to allUsers or allAuthenticatedUsers (enforce public_access_prevention = "enforced")',
  },
  {
    id: 'tf_azure_storage_public_or_http',
    rule: 'CLD-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /\b(?:allow_nested_items_to_be_public|allow_blob_public_access|allowBlobPublicAccess)\s*[:=]\s*true\b|\b(?:enable_https_traffic_only|https_traffic_only_enabled|supportsHttpsTrafficOnly)\s*[:=]\s*false\b/,
    message: 'Azure Storage enables public blob access or disables HTTPS-only transport',
  },
  {
    id: 'tf_rds_publicly_accessible',
    rule: 'CLD-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /\b(?:publicly_accessible|PubliclyAccessible)\s*[:=]\s*true\b/,
    message: 'Managed database sets publicly_accessible = true (deploy in private subnets with publicly_accessible = false)',
  },
  {
    id: 'tf_sg_open_admin_or_db_port',
    rule: 'CLD-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /["'](?:0\.0\.0\.0\/0|::\/0)["']|\bsource_address_prefix\s*=\s*["'](?:\*|Internet)["']/,
    customCheck: (codeLines, idx) => isSensitivePortOpenIngress(codeLines, idx),
    message: 'Security group/firewall exposes admin, database, cache, or all ports to 0.0.0.0/0 or ::/0',
  },
  {
    id: 'tf_eks_public_unrestricted_endpoint',
    rule: 'CLD-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /\bpublic_access_cidrs\s*[:=]\s*\[[^\]]*["']0\.0\.0\.0\/0["']/,
    message: 'Kubernetes cluster API endpoint allows unrestricted 0.0.0.0/0 access (restrict to private VPC or explicit CIDRs)',
  },
  {
    id: 'k8s_or_compose_privileged_true',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /^\s*privileged\s*:\s*true\b/,
    message: 'Container workload runs in privileged: true mode (allows trivial host breakout; enforce PSS restricted)',
  },
  {
    id: 'k8s_host_namespace_enabled',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /^\s*(?:hostPID|hostNetwork|hostIPC)\s*:\s*true\b/,
    message: 'Kubernetes pod shares host PID/Network/IPC namespace (violates Pod Security Standards restricted profile)',
  },
  {
    id: 'k8s_allow_privilege_escalation',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /^\s*allowPrivilegeEscalation\s*:\s*true\b/,
    message: 'Kubernetes container enables allowPrivilegeEscalation: true (must be false under PSS restricted)',
  },
  {
    id: 'k8s_run_as_root',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /^\s*(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)/,
    message: 'Kubernetes container permits root execution (set runAsNonRoot: true and non-zero runAsUser)',
  },
  {
    id: 'k8s_dangerous_capabilities',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /^\s*(?:add|cap_add)\s*:/,
    customCheck: (codeLines, idx) =>
      hasYamlListMatch(codeLines, idx, /\b(?:ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE|SYS_MODULE)\b/),
    message: 'Container adds dangerous Linux capabilities (drop ALL capabilities and avoid SYS_ADMIN/NET_ADMIN/SYS_PTRACE/ALL)',
  },
  {
    id: 'container_docker_sock_mount',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /\/var\/run\/docker\.sock\b/,
    message: 'Container mounts /var/run/docker.sock (equivalent to root access on the host node)',
  },
  {
    id: 'k8s_seccomp_unconfined',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /(?:^\s*seccompProfile\s*:|\b(?:seccomp|apparmor)\s*:\s*unconfined\b)/i,
    customCheck: (codeLines, idx) => hasUnconfinedSeccomp(codeLines, idx),
    message: 'Container sets seccomp/AppArmor profile to Unconfined (enforce seccompProfile.type: RuntimeDefault)',
  },
  {
    id: 'compose_host_network_mode',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => YAML_EXTS.has(ext) && COMPOSE_FILE_RE.test(base),
    regex: /^\s*network_mode\s*:\s*['"]?host['"]?\s*$/,
    message: 'Docker Compose service enables network_mode: host (exposes host loopback and bypasses container network isolation)',
  },
  {
    id: 'k8s_rbac_wildcard_rule',
    rule: 'CLD-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    requiresK8sRbacKind: true,
    regex: /^\s*(?:verbs|resources)\s*:/,
    customCheck: (codeLines, idx) => hasYamlListMatch(codeLines, idx, /(?:^\s*-\s*['"]?\*['"]?\s*$|\[\s*['"]?\*['"]?\s*\])/),
    message: 'Kubernetes Role/ClusterRole grants wildcard "*" verbs or resources (scope to explicit verbs and resource names)',
  },
  {
    id: 'k8s_ingress_nginx_snippet_annotation',
    rule: 'CLD-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /nginx\.ingress\.kubernetes\.io\/(?:configuration|server|stream)-snippet\b|\ballow-snippet-annotations\s*:\s*["']?true["']?/i,
    message: 'NGINX Ingress enables snippet annotations (annotation injection / RCE surface on retired ingress-nginx; migrate to Gateway API)',
  },
  {
    id: 'dockerfile_remote_add_or_curl_pipe',
    rule: 'CLD-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => ext === '.dockerfile' || isDockerfileName(base),
    regex: /^\s*ADD\s+https?:\/\/|\b(?:curl|wget)\b[^|\n]*\|\s*(?:\/bin\/|\/usr\/bin\/)?(?:ba|da|a)?sh\b/i,
    message: 'Dockerfile fetches remote URL via ADD or pipes curl/wget into a shell without integrity verification',
  },
  {
    id: 'tf_unpinned_git_module_ref',
    rule: 'CLD-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => HCL_EXTS.has(ext),
    regex: /\bsource\s*=\s*["'](?:git::|github\.com\/)[^"']*\?ref=(?:main|master|HEAD|develop)["']/,
    message: 'Terraform remote Git module is pinned to a mutable branch ref (pin to an immutable 40-char commit SHA)',
  },
  {
    id: 'gha_pull_request_target',
    rule: 'CLD-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => GHA_WORKFLOW_RE.test(posixRel),
    regex: /\bpull_request_target\b/,
    message: 'GitHub Actions uses pull_request_target (verify PR head code is never checked out or executed with write/secret privileges)',
  },
  {
    id: 'gha_permissions_write_all',
    rule: 'CLD-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => GHA_WORKFLOW_RE.test(posixRel),
    regex: /^\s*permissions\s*:\s*write-all\b/,
    message: 'GitHub Actions workflow grants permissions: write-all (enforce top-level permissions: contents: read)',
  },
  {
    id: 'gha_unpinned_mutable_action_branch',
    rule: 'CLD-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => GHA_WORKFLOW_RE.test(posixRel),
    regex:
      /^\s*-?\s*uses\s*:\s*['"]?[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@(?:main|master|latest|HEAD|v\d+(?:\.\d+)*(?:-[0-9A-Za-z._-]+)?|\d+\.\d+(?:\.\d+)*)['"]?\s*$/,
    message: 'GitHub Actions pins third-party action to a mutable branch or version tag (pin to a 40-char commit SHA)',
  },
  {
    id: 'gitlab_dind_tls_disabled',
    rule: 'CLD-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => GITLAB_CI_RE.test(posixRel),
    regex: /^\s*DOCKER_TLS_CERTDIR\s*:\s*(?:""|'')\s*$/,
    message: 'GitLab CI disables Docker-in-Docker TLS (DOCKER_TLS_CERTDIR: ""); prefer rootless BuildKit/Buildah or TLS certs',
  },
  {
    id: 'argocd_wildcard_cluster_whitelist',
    rule: 'CLD-15',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    requiresArgoCdProjectKind: true,
    regex: /^\s*clusterResourceWhitelist\s*:/,
    customCheck: (codeLines, idx) => hasArgoCdWildcardWhitelist(codeLines, idx),
    message: 'ArgoCD AppProject grants wildcard clusterResourceWhitelist (group: "*", kind: "*"); scope cluster resources per tenant',
  },
  {
    id: 'compose_public_db_port',
    rule: 'CLD-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => YAML_EXTS.has(ext) && COMPOSE_FILE_RE.test(base),
    regex: /^\s*-\s*['"]?(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017|9200|1433):\d+(?:\/(?:tcp|udp))?['"]?\s*$/,
    message: 'Docker Compose publishes a database/cache port on all interfaces (bind explicitly to 127.0.0.1:<port>:<port>)',
  },
  {
    id: 'k8s_sensitive_host_path',
    rule: 'CLD-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    regex: /\bpath\s*:\s*['"]?(\/(?:etc|proc|sys|root|var\/run|var\/log|dev)(?:\/[^'"\s,}]*)?|\/)['"]?(?:\s|,|\}|$)/,
    customCheck: (codeLines, idx, match) => isSensitiveHostPathLine(codeLines, idx, match),
    message: 'Kubernetes pod mounts a sensitive hostPath (/, /etc, /proc, /sys, /root, /var/run, /var/log, /dev); use emptyDir/PVC and PSS restricted',
  },
  {
    id: 'k8s_cluster_admin_binding',
    rule: 'CLD-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    requiresK8sBindingKind: true,
    regex: /^\s*name\s*:\s*['"]?cluster-admin['"]?\s*$/,
    customCheck: (codeLines, idx) => isInsideYamlParentKey(codeLines, idx, /^\s*roleRef\s*:/, 8),
    message: 'Kubernetes RoleBinding/ClusterRoleBinding grants cluster-admin (scope subjects to least-privilege Role/ClusterRole)',
  },
  {
    id: 'gha_run_script_injection',
    rule: 'CLD-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => GHA_WORKFLOW_RE.test(posixRel),
    regex: /\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.(?:ref|label))|issue\.(?:title|body)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[[^\]]+\]\.message|pages\[[^\]]+\]\.page_name)\s*\}\}/,
    customCheck: (codeLines, idx) => isInsideGhaRunBlock(codeLines, idx),
    message: 'GitHub Actions interpolates untrusted github.event.* expression directly inside run: (pass via quoted env: variable instead)',
  },
  {
    id: 'tf_lambda_public_function_url',
    rule: 'CLD-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /\b(?:authorization_type|AuthType)\s*[:=]\s*["']?NONE["']?\b/,
    customCheck: (codeLines, idx) => isInsideLambdaUrlContext(codeLines, idx),
    message: 'AWS Lambda Function URL sets authorization_type/AuthType to NONE (prefer AWS_IAM or front with CloudFront + WAF + signed auth)',
  },
  {
    id: 'tf_oidc_wildcard_sub',
    rule: 'CLD-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /token\.actions\.githubusercontent\.com:sub\b/,
    customCheck: (codeLines, idx) => hasOidcWildcardSub(codeLines, idx),
    message: 'GitHub OIDC IAM trust policy uses a wildcard sub claim (repo:org/*, repo:org/repo:*, or "*"); pin exact repo + branch/environment and immutable IDs',
  },
  {
    id: 'tf_backend_unencrypted_or_kms_no_rotation',
    rule: 'CLD-10',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => HCL_EXTS.has(ext),
    regex: /\bencrypt\s*=\s*false\b/,
    customCheck: (codeLines, idx) => isUnencryptedTfBackend(codeLines, idx),
    message: 'Terraform S3 backend disables state encryption (encrypt = false); enable KMS state encryption and remote state locking',
  },
  {
    id: 'tf_kms_rotation_or_kv_purge_disabled',
    rule: 'CLD-13',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex: /\b(?:enable_key_rotation|purge_protection_enabled|enablePurgeProtection)\s*[:=]\s*false\b/,
    customCheck: (codeLines, idx, match) => isUnrotatedKmsOrNoKvPurge(codeLines, idx, match),
    message: 'AWS KMS key disables automatic rotation or Azure Key Vault disables purge protection (enable rotation/purge protection)',
  },
  {
    id: 'tf_committed_tfstate',
    rule: 'CLD-10',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TFSTATE_FILE_RE.test(base),
    regex: /"terraform_version"\s*:/,
    message: 'Terraform/OpenTofu state file (*.tfstate) appears committed in Git (leaks plaintext secrets; move to encrypted remote state and purge history)',
  },
  {
    id: 'k8s_committed_plain_secret',
    rule: 'CLD-13',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => YAML_EXTS.has(ext) && !GHA_WORKFLOW_RE.test(posixRel),
    requiresK8sPlainSecretKind: true,
    regex: /^\s*(?:data|stringData)\s*:/,
    customCheck: (codeLines, idx) => isNonEmptyK8sSecretData(codeLines, idx),
    message: 'Kubernetes plain Secret manifest with data/stringData committed to Git (use External Secrets Operator, SOPS, or SealedSecrets)',
  },
  {
    id: 'azure_broad_iam_or_aks_local_accounts',
    rule: 'CLD-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => isCloudYamlOrJson(ext, base),
    regex:
      /\brole_definition_name\s*[:=]\s*["'](?:Owner|Contributor|User Access Administrator)["']|\blocal_account_disabled\s*[:=]\s*false\b|\b(?:enable_rbac_authorization|rbac_authorization_enabled|enableRbacAuthorization)\s*[:=]\s*false\b/,
    message: 'Azure IaC assigns broad Owner/Contributor role, keeps AKS local admin accounts enabled, or disables Key Vault RBAC authorization',
  },
  {
    id: 'cloud_hardcoded_provider_secret',
    rule: 'CLD-13',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      isCloudYamlOrJson(ext, base) ||
      ext === '.dockerfile' ||
      isDockerfileName(base) ||
      isCloudCredentialTextFile(ext, base),
    regex:
      /(?:\b(?:A(?:KI|SI)A[0-9A-Z]{16}|(?:sk|rk)_live_[0-9A-Za-z]{20,}|sk-proj-[0-9A-Za-z_-]{20,}|sk-ant-api03-[0-9A-Za-z_-]{20,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{20,}|npm_[0-9A-Za-z]{36}|pypi-[0-9A-Za-z_-]{30,})\b|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ED25519 |ENCRYPTED )?PRIVATE KEY-----|^\s*aws_secret_access_key\s*=\s*([^\s#;]{16,})|:_authToken\s*=\s*([^\s#;]{8,}))/,
    customCheck: (codeLines, idx, match) => isCloudHardcodedProviderSecret(codeLines, idx, match),
    message: 'Hardcoded cloud/provider credential or private key committed in IaC, manifest, CI, credential file, or Dockerfile (use OIDC/Secrets Manager)',
  },
  {
    id: 'dockerfile_latest_or_final_root',
    rule: 'CLD-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => ext === '.dockerfile' || isDockerfileName(base),
    regex: /^\s*(?:FROM\s+(?:--platform=\S+\s+)?\S+:latest(?:\s|$)|USER\s+(?:root(?::\S+)?|0(?::\S+)?)(?:\s|$))/i,
    customCheck: (codeLines, idx, match) => isDockerfileLatestOrFinalRoot(codeLines, idx, match),
    message: 'Dockerfile uses mutable :latest base tag or leaves final container stage running as USER root/0 (pin image digest and set non-root USER)',
  },
];

function maskMultilineBlockComments(lines, ext) {
  let inBlock = false;
  let inBacktick = false;
  const supportsBacktick = BACKTICK_MULTILINE_EXTS.has(ext);
  const goRawBacktick = ext === '.go';
  const isHcl = HCL_EXTS.has(ext);
  return lines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (inBlock) {
        const end = lineText.indexOf('*/');
        if (end >= 0) {
          inBlock = false;
          return lineText.slice(end + 2);
        }
        return '';
      }
      if (inBacktick && lineText.includes('`')) inBacktick = false;
      return lineText;
    }
    if (!inBlock && !inBacktick && !lineText.includes('/*') && !(supportsBacktick && lineText.includes('`'))) {
      return lineText;
    }
    const out = [];
    let quote = null;
    let verbatim = false;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (inBlock) {
        if (ch === '*' && lineText[i + 1] === '/') {
          inBlock = false;
          out.push(' ');
          i++;
        }
        continue;
      }
      if (inBacktick) {
        out.push(ch);
        if (goRawBacktick) {
          if (ch === '`') inBacktick = false;
        } else if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === '`') {
          inBacktick = false;
        }
        continue;
      }
      if (quote) {
        out.push(ch);
        if (verbatim) {
          if (ch === '"' && lineText[i + 1] === '"') {
            out.push('"');
            i++;
          } else if (ch === '"') {
            quote = null;
            verbatim = false;
          }
          continue;
        }
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"') {
        quote = ch;
        verbatim =
          ext === '.cs' && (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'));
        out.push(ch);
        continue;
      }
      if (ch === '`') {
        if (supportsBacktick) inBacktick = true;
        else quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === "'") {
        const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
        if (!isRustLifetime) quote = ch;
        out.push(ch);
        continue;
      }
      if (isHcl && ch === '#') {
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '/') {
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '*') {
        inBlock = true;
        out.push(' ');
        i++;
        continue;
      }
      out.push(ch);
    }
    return out.join('');
  });
}

function maskFileComments(rawLines, ext) {
  if (C_STYLE_COMMENT_EXTS.has(ext)) return maskMultilineBlockComments(rawLines, ext);
  return rawLines;
}

const JS_REGEX_PREV_KEYWORDS = new Set([
  'return', 'case', 'throw', 'typeof', 'void', 'delete', 'in', 'instanceof', 'new', 'of', 'yield', 'await', 'else', 'do',
]);

function readJsRegexLiteralEnd(src, startIdx, budgetRef = null) {
  if (startIdx + 1 >= src.length || src[startIdx + 1] === '/' || src[startIdx + 1] === '*') return -1;
  let j = startIdx + 1;
  let inClass = false;
  let escaped = false;
  while (j < src.length) {
    if (budgetRef) {
      if (budgetRef.remaining <= 0) return -1;
      budgetRef.remaining--;
    }
    const c = src[j];
    if (escaped) {
      escaped = false;
    } else if (c === '\\') {
      escaped = true;
    } else if (c === '[' && !inClass) {
      inClass = true;
    } else if (c === ']' && inClass) {
      inClass = false;
    } else if (c === '/' && !inClass) {
      let end = j + 1;
      while (end < src.length && /[a-z]/i.test(src[end])) end++;
      return end;
    }
    j++;
  }
  return -1;
}

function stripInlineComment(lineText, ext, base = '') {
  if (ext === '.bat' || ext === '.cmd') {
    const trimmed = lineText.trim();
    return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed) ? '' : lineText;
  }
  if (HASH_COMMENT_EXTS.has(ext) || ext === '.sh' || ext === '.bash' || ext === '.ps1' || isDockerfileName(base)) {
    if (!lineText.includes('#')) return lineText;
    let quote = null;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
      if (ch === '#' && (i === 0 || /\s/.test(lineText[i - 1]))) return lineText.slice(0, i);
    }
    return lineText;
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;

  const isHcl = HCL_EXTS.has(ext);
  if (!lineText.includes('//') && !lineText.includes('/*') && !(isHcl && lineText.includes('#'))) return lineText;
  const out = [];
  let quote = null;
  let verbatim = false;
  let escaped = false;
  const supportsJsRegex =
    ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs' || ext === '.mts' || ext === '.cts';
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  let prevTokenType = 'op';
  const regexBudget = { remaining: lineText.length };
  for (let i = 0; i < lineText.length; i++) {
    const ch = lineText[i];
    if (quote) {
      out.push(ch);
      if (verbatim) {
        if (ch === '"' && lineText[i + 1] === '"') {
          out.push('"');
          i++;
        } else if (ch === '"') {
          quote = null;
          verbatim = false;
          prevTokenType = 'value';
        }
        continue;
      }
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) {
        quote = null;
        prevTokenType = 'value';
      }
      continue;
    }
    if (ch === '"') {
      quote = ch;
      verbatim =
        ext === '.cs' && (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'));
      out.push(ch);
      continue;
    }
    if (ch === '`') {
      quote = ch;
      out.push(ch);
      continue;
    }
    if (ch === "'") {
      const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
      if (!isRustLifetime) quote = ch;
      out.push(ch);
      continue;
    }
    if (isHcl && ch === '#') break;
    if (ch === '/' && lineText[i + 1] === '/') break;
    if (ch === '/' && lineText[i + 1] === '*') {
      const end = lineText.indexOf('*/', i + 2);
      if (end < 0) break;
      out.push(' ');
      i = end + 1;
      continue;
    }
    if (supportsJsRegex && ch === '/' && prevTokenType === 'op' && !(isMarkupJsx && i > 0 && lineText[i - 1] === '<')) {
      const reEnd = readJsRegexLiteralEnd(lineText, i, regexBudget);
      if (reEnd > i) {
        out.push(lineText.slice(i, reEnd));
        i = reEnd - 1;
        prevTokenType = 'value';
        continue;
      }
    }
    if (supportsJsRegex && /[A-Za-z0-9_$]/.test(ch)) {
      let end = i + 1;
      while (end < lineText.length && /[A-Za-z0-9_$]/.test(lineText[end])) end++;
      const word = lineText.slice(i, end);
      out.push(word);
      prevTokenType = JS_REGEX_PREV_KEYWORDS.has(word) ? 'op' : 'value';
      i = end - 1;
      continue;
    }
    if (supportsJsRegex && !/\s/.test(ch)) {
      prevTokenType = ch === ')' || ch === ']' || ch === '}' ? 'value' : 'op';
    }
    out.push(ch);
  }
  return out.join('');
}

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (ext === '.pem' || ext === '.key' || ext === '.json') return false;
  if (ext === '.bat' || ext === '.cmd') return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed);
  if (base === 'credentials' || base === '.npmrc' || base === '.pypirc') {
    return trimmed.startsWith('#') || trimmed.startsWith(';');
  }
  if (
    HASH_COMMENT_EXTS.has(ext) ||
    ext === '.sh' ||
    ext === '.bash' ||
    ext === '.ps1' ||
    isDockerfileName(base) ||
    base === '.netrc' ||
    base === '.git-credentials'
  ) {
    return trimmed.startsWith('#');
  }
  if (HCL_EXTS.has(ext) && trimmed.startsWith('#')) return true;
  if (trimmed.startsWith('//')) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isRedFlagCandidateFile(ext, base) {
  return CODE_EXTS.has(ext) || isDockerfileName(base) || TFSTATE_FILE_RE.test(base) || isCloudCredentialTextFile(ext, base);
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function sanitizeOutputPath(p) {
  return String(p ?? '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/[\x00-\x1f\x7f-\x9f\u00ad\u2028\u2029\p{Default_Ignorable_Code_Point}]/gu, '');
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

const QUIET_IGNORE_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'coverage']);
const MAX_COVERAGE_LIST = 50;
const COVERAGE_NOTE =
  'Empty entry_points/red_flags never prove absence of risk: directories, oversize files, truncated walks/lines, and languages listed here were NOT inspected by this guard. Review them manually or with another tool before reporting a clean result. A language listed here may be covered by another sevia guard (see --platform).';
const UNSCANNED_LANGUAGE_EXTS = {
  '.rb': 'Ruby',
  '.erb': 'Ruby (ERB)',
  '.cs': 'C#',
  '.cshtml': 'C# (Razor)',
  '.vb': 'Visual Basic',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.scala': 'Scala',
  '.groovy': 'Groovy',
  '.ex': 'Elixir',
  '.exs': 'Elixir',
  '.tf': 'Terraform',
  '.tfvars': 'Terraform',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.java': 'Java',
  '.go': 'Go',
  '.php': 'PHP',
  '.py': 'Python',
  '.rs': 'Rust',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.mts': 'TypeScript',
  '.cts': 'TypeScript',
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.vue': 'Vue',
  '.svelte': 'Svelte',
  '.astro': 'Astro',
  '.sh': 'Shell',
  '.bash': 'Shell',
  '.ps1': 'PowerShell',
  '.bat': 'Batch',
  '.cmd': 'Batch',
  '.c': 'C',
  '.cpp': 'C++',
};

function createCoverageTracker() {
  return { skippedDirs: [], skippedDirsTotal: 0, skippedFiles: [], skippedFilesTotal: 0, scannedFiles: 0 };
}

function recordSkippedDir(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedDirsTotal++;
  if (tracker.skippedDirs.length < MAX_COVERAGE_LIST) {
    tracker.skippedDirs.push({ path: sanitizeOutputPath(relPath), reason });
  }
}

function recordSkippedFile(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedFilesTotal++;
  if (tracker.skippedFiles.length < MAX_COVERAGE_LIST) {
    tracker.skippedFiles.push({ file: sanitizeOutputPath(relPath), reason });
  }
}

function classifyUnreadable(filePath) {
  try {
    return fs.statSync(filePath).size > MAX_FILE_BYTES ? 'oversize' : 'unreadable';
  } catch {
    return 'unreadable';
  }
}

function buildCoverageReport(tracker, allFiles, { filesTruncated = false, skippedOverlongLines = 0, rootDir = null } = {}) {
  const languages = new Map();
  for (const file of allFiles) {
    const ext = path.extname(file).toLowerCase();
    const language = UNSCANNED_LANGUAGE_EXTS[ext];
    if (!language || CODE_EXTS.has(ext)) continue;
    const entry = languages.get(language) || { language, extensions: new Set(), files: 0, directories: new Set() };
    entry.extensions.add(ext);
    entry.files++;
    if (rootDir) {
      const dirRel = toPosixPath(path.dirname(path.relative(rootDir, file)));
      entry.directories.add(sanitizeOutputPath(dirRel || '.'));
    }
    languages.set(language, entry);
  }
  const unscannedLanguages = [...languages.values()]
    .map((e) => ({
      language: e.language,
      extensions: [...e.extensions].sort(),
      files: e.files,
      directories: [...e.directories].sort().slice(0, 10),
    }))
    .sort((a, b) => b.files - a.files || a.language.localeCompare(b.language));
  return {
    complete:
      tracker.skippedDirsTotal === 0 &&
      tracker.skippedFilesTotal === 0 &&
      unscannedLanguages.length === 0 &&
      !filesTruncated &&
      skippedOverlongLines === 0,
    files_walked: allFiles.length,
    files_pattern_scanned: tracker.scannedFiles,
    files_truncated: Boolean(filesTruncated),
    skipped_overlong_lines: skippedOverlongLines,
    skipped_dirs_total: tracker.skippedDirsTotal,
    skipped_dirs: tracker.skippedDirs,
    skipped_files_total: tracker.skippedFilesTotal,
    skipped_files: tracker.skippedFiles,
    unscanned_languages: unscannedLanguages,
    note: COVERAGE_NOTE,
  };
}

function walkFiles(rootDir, maxFiles = DEFAULT_MAX_FILES, tracker = null) {
  const files = [];
  let truncated = false;
  const unlimited = maxFiles === 0;
  function walk(dir) {
    if (truncated) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      const relPosix = dir === rootDir ? '.' : toPosixPath(path.relative(rootDir, dir));
      recordSkippedDir(tracker, relPosix, 'unreadable');
      return;
    }
    const isProjectRoot = dir === rootDir || entries.some((e) => isProjectManifestEntry(e));
    for (const entry of entries) {
      if (truncated) return;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        const relPosix = toPosixPath(path.relative(rootDir, fullPath));
        if (IGNORE_DIRS.has(entry.name)) {
          if (!QUIET_IGNORE_DIRS.has(entry.name)) {
            recordSkippedDir(tracker, relPosix, 'ignored_dir');
          }
          continue;
        }
        if (isProjectRoot && BUILD_OUTPUT_DIRS.has(entry.name)) {
          recordSkippedDir(tracker, relPosix, 'ignored_dir');
          continue;
        }
        if (INSTALLED_SKILLS_DIR_RE.test(relPosix)) {
          recordSkippedDir(tracker, relPosix, 'installed_skills_dir');
          continue;
        }
        walk(fullPath);
      } else if (entry.isSymbolicLink()) {
        const relPosix = toPosixPath(path.relative(rootDir, fullPath));
        recordSkippedFile(tracker, relPosix, 'symlink');
      } else if (entry.isFile()) {
        if (!unlimited && files.length >= maxFiles) {
          truncated = true;
          return;
        }
        files.push(fullPath);
      }
    }
  }
  walk(rootDir);
  return { files, truncated };
}

function safeReadText(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function getCachedText(filePath, fileCache) {
  if (fileCache.has(filePath)) return fileCache.get(filePath);
  const raw = safeReadText(filePath);
  if (raw !== null) fileCache.set(filePath, raw);
  return raw;
}

function detectStacks(files, fileCache, resolvedRoot) {
  const stacks = new Set();
  for (const full of files) {
    const base = path.basename(full);
    const ext = path.extname(full).toLowerCase();
    const rel = toPosixPath(path.relative(resolvedRoot, full));
    if (
      HCL_EXTS.has(ext) ||
      ext === '.bicep' ||
      TFSTATE_FILE_RE.test(base) ||
      base === '.terraform.lock.hcl' ||
      base === 'Pulumi.yaml' ||
      base === 'Pulumi.yml' ||
      base === 'cdk.json' ||
      SERVERLESS_SAM_RE.test(base)
    ) {
      stacks.add('terraform');
    }
    if (ext === '.bicep') {
      stacks.add('azure');
    }
    if (base === 'samconfig.toml') {
      stacks.add('aws');
    }
    if (base === 'package.json') {
      const rawPkg = getCachedText(full, fileCache);
      if (rawPkg) {
        try {
          const pkg = JSON.parse(rawPkg);
          const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
          const depKeys = Object.keys(deps);
          const hasAwsCdk = Boolean(deps['aws-cdk-lib'] || depKeys.some((k) => k.startsWith('@aws-cdk/')));
          const hasPulumiOrCdktf = Boolean(deps.cdktf || depKeys.some((k) => k.startsWith('@pulumi/')));
          if (hasAwsCdk || hasPulumiOrCdktf) stacks.add('terraform');
          if (hasAwsCdk) stacks.add('aws');
        } catch {
          // ignore malformed package.json
        }
      }
    }
    if (isDockerfileName(base) || COMPOSE_FILE_RE.test(base)) {
      stacks.add('docker');
    }
    if (GHA_WORKFLOW_RE.test(rel)) {
      stacks.add('github_actions');
    }
    if (GITLAB_CI_RE.test(rel)) {
      stacks.add('gitlab_ci');
    }
    if (base === 'Chart.yaml' || base === 'kustomization.yaml' || base === 'kustomization.yml' || base === 'helmfile.yaml') {
      stacks.add('kubernetes');
    }
    if (!isRedFlagCandidateFile(ext, base)) continue;
    const raw = getCachedText(full, fileCache);
    if (!raw) continue;
    if (/\b(?:aws_|arn:aws:|AWSTemplateFormatVersion|AWS::Serverless|AWS::Lambda)|\bprovider\s*"aws"/.test(raw)) stacks.add('aws');
    if (/\b(?:google_|allUsers|allAuthenticatedUsers)|\bprovider\s*"google"/.test(raw) || base === 'cloudbuild.yaml' || base === 'cloudbuild.yml') stacks.add('gcp');
    if (/\bazurerm_|\bprovider\s*"azurerm"|Microsoft\.(?:Storage|Authorization|Network|KeyVault|ContainerService|Web|ManagedIdentity)\//.test(raw) || base === 'azure-pipelines.yml' || base === 'azure-pipelines.yaml') stacks.add('azure');
    if (YAML_EXTS.has(ext) && CLOUD_YAML_K8S_RE.test(raw) && K8S_WORKLOAD_OR_POLICY_KIND_RE.test(raw)) {
      stacks.add('kubernetes');
    }
    if (YAML_EXTS.has(ext) && /\b(?:argoproj\.io|kustomize\.toolkit\.fluxcd\.io|helm\.toolkit\.fluxcd\.io)\//.test(raw)) {
      stacks.add('gitops');
    }
  }
  return [...stacks].sort();
}

function isCloudManifest(base, posixRel, fullPath, fileCache) {
  if (
    base.endsWith('.tf') ||
    base.endsWith('.bicep') ||
    TFSTATE_FILE_RE.test(base) ||
    base === 'terragrunt.hcl' ||
    base === 'Chart.yaml' ||
    base === 'kustomization.yaml' ||
    base === 'kustomization.yml' ||
    base === 'Pulumi.yaml' ||
    base === 'Pulumi.yml' ||
    base === 'cdk.json' ||
    SERVERLESS_SAM_RE.test(base) ||
    isDockerfileName(base) ||
    COMPOSE_FILE_RE.test(base) ||
    GHA_WORKFLOW_RE.test(posixRel) ||
    GITLAB_CI_RE.test(posixRel)
  ) {
    return true;
  }
  const ext = path.extname(base).toLowerCase();
  if (YAML_EXTS.has(ext)) {
    const raw = getCachedText(fullPath, fileCache);
    if (raw && ((CLOUD_YAML_K8S_RE.test(raw) && K8S_WORKLOAD_OR_POLICY_KIND_RE.test(raw)) || CFN_TEMPLATE_RE.test(raw))) {
      return true;
    }
  }
  return false;
}

const HIGH_PRIORITY_ENTRY_CATEGORIES = new Set([
  'cloud_manifest_or_config',
  'committed_credential_file',
  'cloud_iam_or_identity',
  'cloud_network_or_storage',
  'cicd_or_gitops_pipeline',
]);

function selectPrioritizedEntries(entryPoints, maxEntries) {
  const buckets = [new Map(), new Map()];
  for (const ep of entryPoints) {
    const priority = ep.categories.some((c) => HIGH_PRIORITY_ENTRY_CATEGORIES.has(c)) ? 0 : 1;
    const bucket = buckets[priority];
    if (!bucket.has(ep.file)) bucket.set(ep.file, []);
    bucket.get(ep.file).push(ep);
  }
  const selected = [];
  for (const byFile of buckets) {
    if (selected.length >= maxEntries) break;
    const queues = [...byFile.values()];
    let cursor = 0;
    let progressed = true;
    while (selected.length < maxEntries && progressed) {
      progressed = false;
      for (const q of queues) {
        if (cursor < q.length) {
          selected.push(q[cursor]);
          progressed = true;
          if (selected.length >= maxEntries) break;
        }
      }
      cursor++;
    }
  }
  return selected;
}

const HIGH_PRIORITY_RED_FLAG_RULES = new Set(['CLD-01', 'CLD-02', 'CLD-05', 'CLD-07', 'CLD-08', 'CLD-15']);
const HIGH_PRIORITY_RED_FLAG_IDS = new Set([
  'k8s_committed_plain_secret',
  'cloud_hardcoded_provider_secret',
  'tf_committed_tfstate',
  'gha_run_script_injection',
]);
const LOW_PRIORITY_RED_FLAG_IDS = new Set(['dockerfile_latest_or_final_root', 'gha_pull_request_target']);

function getRedFlagPriority(rf) {
  if (LOW_PRIORITY_RED_FLAG_IDS.has(rf.id)) return 2;
  if (HIGH_PRIORITY_RED_FLAG_RULES.has(rf.rule) || HIGH_PRIORITY_RED_FLAG_IDS.has(rf.id)) return 0;
  return 1;
}

function selectPrioritizedRedFlags(redFlags, maxRedFlags) {
  const tiers = [new Map(), new Map(), new Map()];
  for (const rf of redFlags) {
    const tierIdx = getRedFlagPriority(rf);
    const key = `${rf.rule || ''}/${rf.id || ''}`;
    const bucket = tiers[tierIdx];
    if (!bucket.has(key)) bucket.set(key, []);
    bucket.get(key).push(rf);
  }
  const tierQueues = tiers.map((bucket) =>
    [...bucket.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([, items]) => items)
  );
  const selected = [];
  const cursors = tierQueues.map((qs) => qs.map(() => 0));
  for (let t = 0; t <= 1 && selected.length < maxRedFlags; t++) {
    for (let qi = 0; qi < tierQueues[t].length && selected.length < maxRedFlags; qi++) {
      const q = tierQueues[t][qi];
      if (cursors[t][qi] < q.length) {
        selected.push(q[cursors[t][qi]++]);
      }
    }
  }
  for (let t = 0; t < tierQueues.length && selected.length < maxRedFlags; t++) {
    const qs = tierQueues[t];
    let progressed = true;
    while (selected.length < maxRedFlags && progressed) {
      progressed = false;
      for (let qi = 0; qi < qs.length; qi++) {
        if (cursors[t][qi] < qs[qi].length) {
          selected.push(qs[qi][cursors[t][qi]++]);
          progressed = true;
          if (selected.length >= maxRedFlags) break;
        }
      }
    }
  }
  return selected;
}

function computeRecommendedResources(stacks) {
  const rec = [];
  const add = (p) => {
    if (!rec.includes(p)) rec.push(p);
  };
  if (stacks.includes('aws') || stacks.includes('gcp') || stacks.includes('azure')) {
    add('resources/01-iam-identity-secrets.md');
    add('resources/02-network-storage-ingress.md');
  }
  if (stacks.includes('gcp') || stacks.includes('azure')) {
    add('resources/stacks/gcp-azure-multicloud.md');
  }
  if (stacks.includes('kubernetes') || stacks.includes('docker') || stacks.includes('gitops')) {
    add('resources/03-kubernetes-containers.md');
  }
  if (stacks.includes('terraform')) {
    add('resources/stacks/terraform-iac.md');
  }
  if (stacks.includes('github_actions') || stacks.includes('gitlab_ci') || stacks.includes('gitops')) {
    add('resources/stacks/ci-cd-gitops.md');
  }
  return rec;
}

const DIAGNOSTIC_CALL_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.vue',
  '.svelte',
  '.astro',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.kts',
  '.swift',
  '.m',
  '.mm',
  '.dart',
  '.cs',
  '.php',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
]);

const DIAGNOSTIC_CALL_RE =
  /(?:\b(?:throw\s+new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|raise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|(?:Error|Exception|TypeError|RangeError|SyntaxError|ReferenceError|URIError|EvalError|AggregateError|AssertionError|SecurityException|IllegalArgumentException|IllegalStateException|RuntimeException|InvalidOperationException|ArgumentException|ValueError|RuntimeError|PermissionError)|console\.(?:log|info|warn|error|debug|trace|assert)|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|panic|print|println|printf)|fmt\.(?:Errorf|Print|Println|Printf)|errors\.(?:New|Errorf)|Log\.(?:v|d|i|w|e|wtf)|os_log|NSLog|debugPrint)|(?:\b(?:panic|eprintln|println|anyhow|bail)!))\s*\(/g;

const JS_REGEX_PREFIX_CHARS = new Set([
  '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '~', '^', '+', '-', '*', '%', '<', '>',
]);
const JS_REGEX_PREFIX_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete', 'await', 'yield', 'else', 'do', 'new',
]);

function canStartJsRegexLiteral(lineText, slashIdx, ext) {
  if (slashIdx + 1 >= lineText.length) return false;
  const next = lineText[slashIdx + 1];
  if (next === '/' || next === '*') return false;
  const isJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  let prev = slashIdx - 1;
  while (prev >= 0 && (lineText[prev] === ' ' || lineText[prev] === '\t')) prev--;
  if (prev < 0) return true;
  const prevCh = lineText[prev];
  if (isJsx && prevCh === '<' && prev === slashIdx - 1) return false;
  if (isJsx && next === '>' && prevCh === '}') return false;
  if (prevCh === '+' && prev > 0 && lineText[prev - 1] === '+') return false;
  if (prevCh === '-' && prev > 0 && lineText[prev - 1] === '-') return false;
  if (JS_REGEX_PREFIX_CHARS.has(prevCh)) return true;
  if (/[A-Za-z0-9_$]/.test(prevCh)) {
    let start = prev;
    while (start > 0 && prev - start < 12 && /[A-Za-z0-9_$]/.test(lineText[start - 1])) start--;
    const word = lineText.slice(start, prev + 1);
    if (!JS_REGEX_PREFIX_KEYWORDS.has(word)) return false;
    let beforeWord = start - 1;
    while (beforeWord >= 0 && (lineText[beforeWord] === ' ' || lineText[beforeWord] === '\t')) beforeWord--;
    if (beforeWord >= 0 && lineText[beforeWord] === '.') return false;
    return true;
  }
  return false;
}

function skipJsRegexLiteral(lineText, pos, ext, budgetRef) {
  if (budgetRef.remaining <= 0 || !canStartJsRegexLiteral(lineText, pos, ext)) return -1;
  let j = pos + 1;
  let inClass = false;
  while (j < lineText.length && budgetRef.remaining > 0) {
    budgetRef.remaining--;
    const c = lineText[j];
    if (c === '\\' && j + 1 < lineText.length) {
      j += 2;
      continue;
    }
    if (c === '[' && !inClass) {
      inClass = true;
      j++;
      continue;
    }
    if (c === ']' && inClass) {
      inClass = false;
      j++;
      continue;
    }
    if (c === '/' && !inClass) {
      j++;
      while (j < lineText.length && /[A-Za-z]/.test(lineText[j])) j++;
      return j;
    }
    j++;
  }
  return -1;
}

function maskDiagnosticLines(codeLines, ext = '.js') {
  if (!Array.isArray(codeLines) || codeLines.length === 0) return codeLines;
  if (ext === '.tf' || ext === '.hcl') {
    return codeLines.map((lineText) => {
      if (!lineText || lineText.length > MAX_LINE_LENGTH || !/\berror_message\s*=/.test(lineText)) return lineText;
      return lineText.replace(
        /(\berror_message\s*=\s*)"((?:[^"\\]|\\.)*)"/g,
        (_m, prefix, inner) => `${prefix}"${' '.repeat(inner.length)}"`
      );
    });
  }
  if (!DIAGNOSTIC_CALL_EXTS.has(ext)) return codeLines;

  const isJs =
    ext === '.ts' ||
    ext === '.tsx' ||
    ext === '.js' ||
    ext === '.jsx' ||
    ext === '.mjs' ||
    ext === '.cjs' ||
    ext === '.mts' ||
    ext === '.cts' ||
    ext === '.vue' ||
    ext === '.svelte' ||
    ext === '.astro';
  const isRust = ext === '.rs';
  const isGo = ext === '.go';
  const isPy = ext === '.py';
  const isAtString = ext === '.cs' || ext === '.m' || ext === '.mm';
  const MAX_DIAG_SPAN_LINES = 8;

  let diagDepth = 0;
  let spanRemaining = 0;
  let inBacktick = false;
  let interpDepth = 0;
  let interpQuote = null;
  let interpEsc = false;

  return codeLines.map((lineText) => {
    if (!lineText || lineText.length > MAX_LINE_LENGTH) {
      if (diagDepth > 0 && --spanRemaining <= 0) {
        diagDepth = 0;
        inBacktick = false;
        interpDepth = 0;
        interpQuote = null;
        interpEsc = false;
      }
      return lineText;
    }
    if (diagDepth === 0) {
      DIAGNOSTIC_CALL_RE.lastIndex = 0;
      if (!DIAGNOSTIC_CALL_RE.test(lineText)) return lineText;
    }

    const chars = lineText.split('');
    let i = 0;
    const regexBudget = { remaining: lineText.length };

    const scanDiagRange = (startIdx) => {
      let pos = startIdx;
      while (pos < lineText.length && diagDepth > 0) {
        const ch = lineText[pos];
        if (inBacktick) {
          if (interpDepth > 0) {
            if (interpQuote) {
              if (interpEsc) interpEsc = false;
              else if (ch === '\\') interpEsc = true;
              else if (ch === interpQuote) interpQuote = null;
              pos++;
              continue;
            }
            if (ch === "'" || ch === '"') {
              interpQuote = ch;
              pos++;
              continue;
            }
            if (isJs && ch === '/') {
              const rxEnd = skipJsRegexLiteral(lineText, pos, ext, regexBudget);
              if (rxEnd > pos) {
                pos = rxEnd;
                continue;
              }
            }
            if (ch === '{') interpDepth++;
            else if (ch === '}') {
              interpDepth--;
              if (interpDepth === 0) {
                interpQuote = null;
                interpEsc = false;
              }
            }
            pos++;
            continue;
          }
          if (ch === '\\' && pos + 1 < lineText.length) {
            if (diagDepth === 1) {
              chars[pos] = ' ';
              chars[pos + 1] = ' ';
            }
            pos += 2;
            continue;
          }
          if (ch === '$' && lineText[pos + 1] === '{') {
            interpDepth = 1;
            pos += 2;
            continue;
          }
          if (ch === '`') {
            inBacktick = false;
            pos++;
            continue;
          }
          if (diagDepth === 1) chars[pos] = ' ';
          pos++;
          continue;
        }
        if (isAtString && ch === '@' && lineText[pos + 1] === '"') {
          let j = pos + 2;
          while (j < lineText.length) {
            if (ext === '.cs' && lineText[j] === '"' && lineText[j + 1] === '"') {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (ext !== '.cs' && lineText[j] === '\\' && j + 1 < lineText.length) {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (lineText[j] === '"') break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (ch === '`' && isJs) {
          inBacktick = true;
          interpDepth = 0;
          pos++;
          continue;
        }
        if (ch === '`' && isGo) {
          let j = pos + 1;
          while (j < lineText.length && lineText[j] !== '`') {
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (isJs && ch === '/') {
          const rxEnd = skipJsRegexLiteral(lineText, pos, ext, regexBudget);
          if (rxEnd > pos) {
            pos = rxEnd;
            continue;
          }
        }
        if (ch === '"' || (ch === "'" && !isRust)) {
          const quote = ch;
          const isPyFString =
            isPy &&
            pos > 0 &&
            /(?:^|[^A-Za-z0-9_])(?:[rRuUbB]?[fF]|[fF][rR])$/.test(lineText.slice(Math.max(0, pos - 3), pos));
          let j = pos + 1;
          let pyBrace = 0;
          while (j < lineText.length) {
            const c = lineText[j];
            if (isPyFString) {
              if (pyBrace > 0) {
                if (c === '{') pyBrace++;
                else if (c === '}') pyBrace--;
                j++;
                continue;
              }
              if (c === '{') {
                if (lineText[j + 1] === '{') {
                  if (diagDepth === 1) {
                    chars[j] = ' ';
                    chars[j + 1] = ' ';
                  }
                  j += 2;
                  continue;
                }
                pyBrace = 1;
                j++;
                continue;
              }
            }
            if (c === '\\' && j + 1 < lineText.length) {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (c === quote) break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (ch === '(') diagDepth++;
        else if (ch === ')') diagDepth--;
        pos++;
      }
      return pos;
    };

    let scanPos = 0;
    let preQuote = null;
    let preVerbatim = false;
    let preEsc = false;

    if (diagDepth > 0) {
      i = scanDiagRange(0);
      scanPos = i;
    }

    while (i < lineText.length) {
      DIAGNOSTIC_CALL_RE.lastIndex = i;
      const m = DIAGNOSTIC_CALL_RE.exec(lineText);
      if (!m) break;
      for (let k = scanPos; k < m.index; k++) {
        const c = lineText[k];
        if (preQuote) {
          if (preVerbatim) {
            if (c === '"' && lineText[k + 1] === '"') {
              k++;
            } else if (c === '"') {
              preQuote = null;
              preVerbatim = false;
            }
          } else if (preEsc) {
            preEsc = false;
          } else if (c === '\\' && !(isGo && preQuote === '`')) {
            preEsc = true;
          } else if (c === preQuote) {
            preQuote = null;
          }
        } else if (isJs && c === '/') {
          const rxEnd = skipJsRegexLiteral(lineText, k, ext, regexBudget);
          if (rxEnd > k) {
            k = rxEnd - 1;
          }
        } else if (ext === '.cs' && c === '@' && lineText[k + 1] === '"') {
          preQuote = '"';
          preVerbatim = true;
          k++;
        } else if (c === '"' || (c === "'" && !isRust) || (c === '`' && (isJs || isGo))) {
          preQuote = c;
          preVerbatim = false;
        }
      }
      scanPos = m.index;
      if (preQuote) {
        i = m.index + m[0].length;
        continue;
      }
      diagDepth = 1;
      spanRemaining = MAX_DIAG_SPAN_LINES;
      i = scanDiagRange(m.index + m[0].length);
      scanPos = i;
      preQuote = null;
      preVerbatim = false;
      preEsc = false;
    }

    if (diagDepth > 0 && --spanRemaining <= 0) {
      diagDepth = 0;
      inBacktick = false;
      interpDepth = 0;
      interpQuote = null;
      interpEsc = false;
    }

    return chars.join('');
  });
}

function maskDiagnosticMessageStrings(lineText, ext = '.js') {
  return maskDiagnosticLines([lineText], ext)[0];
}

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles >= 0 ? options.maxFiles : DEFAULT_MAX_FILES;
  const includeTests = Boolean(options.includeTests);
  const resolvedRoot = path.resolve(targetDir || '.');
  const coverageTracker = createCoverageTracker();
  const { files: allFiles, truncated: filesTruncated } = walkFiles(resolvedRoot, maxFiles, coverageTracker);
  const fileCache = new Map();
  const stacks = detectStacks(allFiles, fileCache, resolvedRoot);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;
  let skippedOverlongLines = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const safeRel = sanitizeOutputPath(posixRel);
    const isTestFile = isTestOrFixturePath(posixRel, base);

    if (isBinaryCredentialFile(ext)) {
      if (!includeTests && isTestFile) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      } else {
        entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
        recordSkippedFile(coverageTracker, posixRel, 'binary_credential_file');
      }
      fileCache.delete(filePath);
      continue;
    }

    if (isCloudManifest(base, posixRel, filePath, fileCache) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['cloud_manifest_or_config'] });
    } else if (isSensitiveCredentialFile(ext, base) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
    }

    const isCandidate = isRedFlagCandidateFile(ext, base);
    const scanCode = isCandidate && (includeTests || !isTestFile);
    let applicableRedFlags = [];
    if (isCandidate) {
      if (!includeTests && isTestFile) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }
    if (!includeTests && isTestFile && isCandidate) {
      recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
    }

    if (!scanCode && applicableRedFlags.length === 0) {
      if (isSensitiveCredentialFile(ext, base) && (includeTests || !isTestFile)) {
        recordSkippedFile(coverageTracker, posixRel, 'unsupported_credential_file');
      } else if (isSensitiveCredentialFile(ext, base) && !includeTests && isTestFile && !isCandidate) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      }
      fileCache.delete(filePath);
      continue;
    }

    const content = getCachedText(filePath, fileCache);
    fileCache.delete(filePath);
    if (content === null) {
      recordSkippedFile(coverageTracker, posixRel, classifyUnreadable(filePath));
      continue;
    }
    if (!content) continue;
    coverageTracker.scannedFiles++;

    const rawLines = content.split(/\r?\n/);
    const lines = maskFileComments(rawLines, ext);
    const codeLines = maskDiagnosticLines(
      lines.map((lineText) => {
        if (lineText.length > MAX_LINE_LENGTH) return '';
        return isCommentLine(lineText, ext, base) ? '' : stripInlineComment(lineText, ext, base);
      }),
      ext
    );
    const fileCodeText = codeLines.join('\n');
    const isK8sRbacFile = YAML_EXTS.has(ext) && K8S_RBAC_KIND_RE.test(fileCodeText);
    const isK8sBindingFile = YAML_EXTS.has(ext) && K8S_BINDING_KIND_RE.test(fileCodeText);
    const isK8sPlainSecretFile =
      YAML_EXTS.has(ext) &&
      CLOUD_YAML_K8S_RE.test(fileCodeText) &&
      K8S_SECRET_KIND_RE.test(fileCodeText) &&
      !K8S_ENCRYPTED_SECRET_RE.test(fileCodeText);
    const isArgoCdProjectFile = YAML_EXTS.has(ext) && ARGOCD_PROJECT_KIND_RE.test(fileCodeText);

    lines.forEach((lineText, idx) => {
      if (lineText.length > MAX_LINE_LENGTH) {
        skippedOverlongLines++;
        return;
      }
      const codeLine = codeLines[idx];

      if (scanCode && codeLine.trim()) {
        const matched = [];
        for (const pat of ENTRY_POINT_PATTERNS) {
          if (pat.regex.test(codeLine)) matched.push(pat.type);
        }
        if (matched.length > 0) {
          entryPoints.push({ file: safeRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0 && codeLine.trim()) {
        for (const rf of applicableRedFlags) {
          if (rf.requiresK8sRbacKind && !isK8sRbacFile) continue;
          if (rf.requiresK8sBindingKind && !isK8sBindingFile) continue;
          if (rf.requiresK8sPlainSecretKind && !isK8sPlainSecretFile) continue;
          if (rf.requiresArgoCdProjectKind && !isArgoCdProjectFile) continue;
          const matchFlags = rf.regex.flags.includes('g') ? rf.regex.flags : `${rf.regex.flags}g`;
          const lineRe = new RegExp(rf.regex.source, matchFlags);
          let matchedRule = false;
          let match;
          while ((match = lineRe.exec(codeLine)) !== null) {
            if (!rf.customCheck || rf.customCheck(codeLines, idx, match)) {
              matchedRule = true;
              break;
            }
            if (match[0].length === 0) lineRe.lastIndex++;
          }
          if (!matchedRule) continue;
          redFlags.push({
            id: rf.id,
            rule: rf.rule,
            signal: rf.signal,
            requires_falsification: true,
            file: safeRel,
            line: idx + 1,
            message: rf.message,
          });
        }
      }
    });
  }

  const summaryByCategory = {};
  for (const ep of entryPoints) {
    for (const cat of ep.categories) {
      summaryByCategory[cat] = (summaryByCategory[cat] || 0) + 1;
    }
  }
  const redFlagsByRule = {};
  for (const rf of redFlags) {
    redFlagsByRule[rf.rule] = (redFlagsByRule[rf.rule] || 0) + 1;
  }

  const truncated = maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = truncated ? selectPrioritizedEntries(entryPoints, maxEntries) : entryPoints;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? selectPrioritizedRedFlags(redFlags, maxRedFlags) : redFlags;

  return {
    platform: 'cloud',
    paths_are_untrusted_data: true,
    target: sanitizeOutputPath(resolvedRoot),
    detected_stacks: stacks,
    recommended_resources: computeRecommendedResources(stacks),
    total_files_walked: allFiles.length,
    total_files_scanned: coverageTracker.scannedFiles,
    coverage: buildCoverageReport(coverageTracker, allFiles, { filesTruncated, skippedOverlongLines, rootDir: resolvedRoot }),
    files_truncated: filesTruncated,
    max_files_limit: maxFiles,
    skipped_overlong_lines: skippedOverlongLines,
    total_entry_points: entryPoints.length,
    returned_entry_points: returned.length,
    truncated,
    summary_by_category: summaryByCategory,
    entry_points: returned,
    red_flags_note: RED_FLAGS_NOTE,
    red_flags_include_tests: includeTests,
    red_flags_skipped_test_files: skippedTestFiles,
    total_red_flags: redFlags.length,
    returned_red_flags: returnedRedFlags.length,
    red_flags_truncated: redFlagsTruncated,
    red_flags_by_rule: redFlagsByRule,
    red_flags: returnedRedFlags,
  };
}

function scanRedFlags(targetDir = '.', options = {}) {
  const inv = buildInventory(targetDir, {
    maxEntries: 0,
    maxRedFlags: options.maxRedFlags ?? 100,
    maxFiles: options.maxFiles,
    includeTests: Boolean(options.includeTests),
  });
  return {
    platform: 'cloud',
    paths_are_untrusted_data: true,
    target: inv.target,
    detected_stacks: inv.detected_stacks,
    total_files_walked: inv.total_files_walked,
    total_files_scanned: inv.total_files_scanned,
    coverage: inv.coverage,
    files_truncated: inv.files_truncated,
    skipped_overlong_lines: inv.skipped_overlong_lines,
    red_flags_note: inv.red_flags_note,
    include_tests: inv.red_flags_include_tests,
    skipped_test_files: inv.red_flags_skipped_test_files,
    total_red_flags: inv.total_red_flags,
    returned_red_flags: inv.returned_red_flags,
    truncated: inv.red_flags_truncated,
    red_flags_by_rule: inv.red_flags_by_rule,
    red_flags: inv.red_flags,
  };
}

function isValidCloudRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^CLD-(\d{2})$/.exec(rule);
  if (!match) return false;
  const num = Number(match[1]);
  return num >= 1 && num <= 16;
}

function verifyLocationOnDisk(rootDir, location, fileLinesCache, options = {}) {
  const trimmed = location.trim();
  const match = /^(.+?):(\d+)(?::(\d+))?$/.exec(trimmed);
  if (!match) {
    const sep = trimmed.lastIndexOf(':');
    if (sep <= 0) return `location "${location}" must be in "file:line" format when --root is set.`;
    return `location "${location}" has invalid line number "${trimmed.slice(sep + 1).trim()}".`;
  }
  const relFile = match[1].trim();
  const lineNum = Number(match[2]);
  const colNum = match[3] !== undefined ? Number(match[3]) : null;
  if (!relFile) return `location "${location}" must be in "file:line" format when --root is set.`;
  if (!Number.isInteger(lineNum) || lineNum < 1 || (colNum !== null && (!Number.isInteger(colNum) || colNum < 1))) {
    return `location "${location}" has invalid line number "${match[2]}".`;
  }
  let realRoot;
  try {
    realRoot = fs.realpathSync(path.resolve(rootDir));
  } catch {
    return `invalid --root directory "${rootDir}".`;
  }
  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  const fullPath = path.resolve(realRoot, relFile);
  if (fullPath !== realRoot && !fullPath.startsWith(rootPrefix)) {
    return `location "${location}" escapes --root directory.`;
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
    return `location "${location}" resolves via symlink outside --root directory.`;
  }
  try {
    if (!fs.statSync(realTarget).isFile()) {
      return `location "${location}" references a file that does not exist under --root.`;
    }
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  const ext = path.extname(realTarget).toLowerCase();
  const base = path.basename(realTarget);
  let cached = fileLinesCache.get(realTarget);
  if (cached === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) return `location "${location}" could not be read under --root.`;
    const rawLines = content.split(/\r?\n/);
    const needsMasking = C_STYLE_COMMENT_EXTS.has(ext);
    const maskedLines = needsMasking ? maskFileComments(rawLines, ext) : null;
    cached = { rawLines, maskedLines };
    fileLinesCache.set(realTarget, cached);
  }
  if (lineNum > cached.rawLines.length) {
    return `location "${location}" line ${lineNum} exceeds file length (${cached.rawLines.length} lines).`;
  }
  const rawLine = cached.rawLines[lineNum - 1];
  if (!rawLine.trim()) {
    return `location "${location}" points at a blank line; cite the line that contains the vulnerable code or config.`;
  }
  if (
    options.rejectCommentLine &&
    (isCommentLine(rawLine, ext, base) || (cached.maskedLines !== null && !cached.maskedLines[lineNum - 1].trim()))
  ) {
    return `location "${location}" points at a comment-only line; EXPLOITABLE findings must cite executable code or config.`;
  }
  if (options.codeSnippet !== undefined && options.codeSnippet !== null) {
    if (typeof options.codeSnippet !== 'string' || options.codeSnippet.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
      return `code_snippet must be a string with at least ${MIN_CODE_SNIPPET_CHARS} non-whitespace characters.`;
    }
    const snippetTrimmed = options.codeSnippet.trim();
    const snippetLineCount = Math.max(1, snippetTrimmed.split(/\r?\n/).length);
    const startIdx = lineNum - 1;
    const endIdx = Math.min(cached.rawLines.length - 1, lineNum - 1 + snippetLineCount - 1);
    const sourceSlice =
      options.rejectCommentLine && cached.maskedLines !== null
        ? cached.maskedLines.slice(startIdx, endIdx + 1)
        : cached.rawLines.slice(startIdx, endIdx + 1);
    const comparableSlice = options.rejectCommentLine
      ? sourceSlice.map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
      : sourceSlice;
    const windowNorm = comparableSlice.join('\n').trim().replace(/\s+/g, ' ');
    const snippetNorm = snippetTrimmed.replace(/\s+/g, ' ');
    if (!windowNorm.includes(snippetNorm)) {
      return `code_snippet does not match actual code around "${location}" on disk.`;
    }
  }
  return null;
}

const TRACE_LINKS = ['entry_point', 'data_flow', 'failed_control', 'impact'];
const MIN_TRACE_LINK_CHARS = 8;
const MIN_CODE_SNIPPET_CHARS = 4;

function checkTraceQuality(trace) {
  if (!TRACE_LINKS.every((key) => isNonEmptyString(trace[key]))) return [];
  const problems = [];
  const tooShort = TRACE_LINKS.filter((key) => trace[key].trim().length < MIN_TRACE_LINK_CHARS);
  if (tooShort.length > 0) {
    problems.push(
      `exploit_trace links too short (< ${MIN_TRACE_LINK_CHARS} chars): ${tooShort.join(', ')}. Describe the concrete route, sink, missing control, and impact.`
    );
  }
  const lowEntropy = TRACE_LINKS.filter((key) => {
    const val = trace[key].trim();
    const compact = val.replace(/\s+/g, '').toLowerCase();
    return val.length >= MIN_TRACE_LINK_CHARS && (new Set(compact).size < 4 || !/[a-z0-9]{2,}/i.test(val));
  });
  if (lowEntropy.length > 0) {
    problems.push(
      `exploit_trace links lack meaningful detail (placeholder/repeated chars): ${lowEntropy.join(', ')}.`
    );
  }
  const normalized = TRACE_LINKS.map((key) => trace[key].trim().toLowerCase().replace(/\s+/g, ' '));
  if (new Set(normalized).size < TRACE_LINKS.length) {
    problems.push('exploit_trace links must be distinct (repeated text carries no evidence).');
  }
  return problems;
}

function validateFindings(payload, options = {}) {
  const errors = [];
  const rootDir = options.rootDir ? path.resolve(options.rootDir) : null;
  const fileLinesCache = new Map();
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.findings)) {
    return { valid: false, errors: ['Root JSON must be an object containing a "findings" array.'] };
  }

  const allowedStatuses = new Set(['EXPLOITABLE', 'UNVERIFIED', 'HARDENING']);
  const exploitableSeverities = new Set(['CRITICAL', 'HIGH', 'MEDIUM']);
  const nonExploitableSeverities = new Set(['LOW', 'INFO', null, undefined]);
  const seenIds = new Set();
  if (options.requireRoot && !rootDir) {
    errors.push(
      '--root <dir> is required so file:line locations are verified on disk (or pass --allow-unverified-locations to skip disk checks).'
    );
  }
  let rootValid = false;
  if (rootDir) {
    try {
      if (fs.statSync(rootDir).isDirectory()) {
        fs.realpathSync(rootDir);
        rootValid = true;
      } else {
        errors.push(`invalid --root directory "${options.rootDir}" (not a directory).`);
      }
    } catch {
      errors.push(`invalid --root directory "${options.rootDir}".`);
    }
  }

  let snippetsVerified = 0;
  const missingSnippetExploitableIds = [];

  payload.findings.forEach((item, index) => {
    const prefix = `findings[${index}] (${item && isNonEmptyString(item.id) ? item.id : 'no-id'})`;
    if (!item || typeof item !== 'object') {
      errors.push(`${prefix}: finding must be an object.`);
      return;
    }
    if (!isNonEmptyString(item.id)) {
      errors.push(`${prefix}: missing non-empty "id".`);
    } else if (seenIds.has(item.id)) {
      errors.push(`${prefix}: duplicate finding "id" "${item.id}".`);
    } else {
      seenIds.add(item.id);
    }
    if (!isValidCloudRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected CLD-01..16).`);
    }
    const hasSnippetField = item.code_snippet !== undefined;
    let snippetFormatValid = true;
    if (hasSnippetField) {
      if (typeof item.code_snippet !== 'string' || item.code_snippet.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
        errors.push(`${prefix}: "code_snippet" must be a string with at least ${MIN_CODE_SNIPPET_CHARS} non-whitespace characters.`);
        snippetFormatValid = false;
      }
    }
    if (!isNonEmptyString(item.location)) {
      errors.push(`${prefix}: missing "location" (expected "file:line").`);
    } else if (rootDir && rootValid) {
      const locErr = verifyLocationOnDisk(rootDir, item.location, fileLinesCache, {
        rejectCommentLine: item.status === 'EXPLOITABLE',
        codeSnippet: hasSnippetField && snippetFormatValid ? item.code_snippet : undefined,
      });
      if (locErr) errors.push(`${prefix}: ${locErr}`);
      else if (hasSnippetField && snippetFormatValid) snippetsVerified++;
    }
    if (!allowedStatuses.has(item.status)) {
      errors.push(`${prefix}: invalid "status" "${item.status}" (must be EXPLOITABLE, UNVERIFIED, or HARDENING).`);
      return;
    }
    if (item.status === 'EXPLOITABLE') {
      if (!exploitableSeverities.has(item.severity)) {
        errors.push(`${prefix}: EXPLOITABLE finding must have severity CRITICAL, HIGH, or MEDIUM.`);
      }
      const trace = item.exploit_trace;
      if (
        !trace ||
        typeof trace !== 'object' ||
        !isNonEmptyString(trace.entry_point) ||
        !isNonEmptyString(trace.data_flow) ||
        !isNonEmptyString(trace.failed_control) ||
        !isNonEmptyString(trace.impact)
      ) {
        errors.push(
          `${prefix}: EXPLOITABLE finding requires non-empty 4-link "exploit_trace" strings (entry_point, data_flow, failed_control, impact).`
        );
      }
      if (trace && typeof trace === 'object') {
        for (const problem of checkTraceQuality(trace)) errors.push(`${prefix}: ${problem}`);
      }
      if (item.falsification_checked !== true) {
        errors.push(`${prefix}: EXPLOITABLE finding must set "falsification_checked": true.`);
      }
      if (!hasSnippetField) {
        if (options.requireSnippet) {
          errors.push(
            `${prefix}: EXPLOITABLE finding requires non-empty "code_snippet" matching the cited location when --require-snippet is set.`
          );
        } else if (rootDir && rootValid) {
          missingSnippetExploitableIds.push(isNonEmptyString(item.id) ? item.id : `findings[${index}]`);
        }
      }
    }
    if (item.status === 'UNVERIFIED') {
      if (item.severity !== null && item.severity !== undefined) {
        errors.push(`${prefix}: UNVERIFIED finding MUST NOT have a severity score (found "${item.severity}").`);
      }
      if (!isNonEmptyString(item.verification_needed)) {
        errors.push(`${prefix}: UNVERIFIED finding must specify non-empty "verification_needed".`);
      }
    }
    if (item.status === 'HARDENING') {
      if (!nonExploitableSeverities.has(item.severity)) {
        errors.push(`${prefix}: HARDENING note cannot have CRITICAL/HIGH/MEDIUM severity (found "${item.severity}").`);
      }
    }
  });

  const warnings = [];
  if (!rootDir && payload.findings.length > 0) {
    warnings.push('Locations were NOT verified on disk. Re-run with --root <dir> so file:line evidence is checked.');
  } else if (missingSnippetExploitableIds.length > 0) {
    warnings.push(
      `EXPLOITABLE finding(s) omitted "code_snippet" (${missingSnippetExploitableIds.join(', ')}). Quote the cited code so --root verifies content, not only line bounds (or pass --require-snippet to enforce).`
    );
  }
  const result = {
    valid: errors.length === 0,
    total_findings: payload.findings.length,
    errors,
    locations_verified: Boolean(rootDir && rootValid),
    snippets_verified: snippetsVerified,
  };
  if (warnings.length > 0) {
    result.warnings = warnings;
  }
  return result;
}

function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`cloud-guard self-test failed: ${msg}`);
      process.exit(1);
    }
    assertions.push(msg);
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloud-guard-test-'));
  const vulnDir = path.join(tmpDir, 'vuln');
  const safeDir = path.join(tmpDir, 'safe');
  try {
    const synthAwsKey = 'AKIA' + 'Q3EXAMPL' + '7K2M9TXB';
    const awsDocExampleKey = 'AKIAIOSFODNN7' + 'EXAMPLE';
    const awsPlaceholderKey = 'AKIA' + 'X'.repeat(16);
    const vulnFixtures = {
      'infra/main.tf': [
        'provider "aws" {',
        '  region     = "us-east-1"',
        `  access_key = "${synthAwsKey}"`,
        '}',
        'provider "google" { project = "demo" }',
        'provider "azurerm" { features {} }',
        'data "aws_iam_policy_document" "bad" {',
        '  statement {',
        '    effect    = "Allow"',
        '    actions   = ["*"]',
        '    resources = ["*"]',
        '  }',
        '}',
        'resource "aws_iam_role_policy_attachment" "adm" {',
        '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"',
        '}',
        'resource "aws_launch_template" "ec2" {',
        '  metadata_options { http_tokens = "optional" }',
        '}',
        'resource "google_container_cluster" "gke" {',
        '  node_config { metadata = { "disable-legacy-endpoints" = "false" } }',
        '}',
        'resource "aws_s3_bucket_acl" "pub" { acl = "public-read" }',
        'resource "aws_s3_bucket_public_access_block" "pub" { block_public_acls = false }',
        'resource "aws_db_instance" "db" {',
        '  storage_encrypted   = false',
        '  publicly_accessible = true',
        '}',
        'resource "google_storage_bucket_iam_member" "pub" { member = "allUsers" }',
        'resource "azurerm_storage_account" "sa" { allow_nested_items_to_be_public = true }',
        'resource "aws_security_group" "ssh" {',
        '  ingress {',
        '    from_port   = 22',
        '    to_port     = 22',
        '    protocol    = "tcp"',
        '    cidr_blocks = ["0.0.0.0/0"]',
        '  }',
        '}',
        'resource "aws_eks_cluster" "k" {',
        '  vpc_config { public_access_cidrs = ["0.0.0.0/0"] }',
        '}',
        'resource "aws_lambda_function_url" "pub_fn" {',
        '  function_name      = "orders-api"',
        '  authorization_type = "NONE"',
        '}',
        'data "aws_iam_policy_document" "oidc_wild" {',
        '  statement {',
        '    actions = ["sts:AssumeRoleWithWebIdentity"]',
        '    condition {',
        '      test     = "StringLike"',
        '      variable = "token.actions.githubusercontent.com:sub"',
        '      values   = ["repo:acme/*"]',
        '    }',
        '  }',
        '}',
        'terraform {',
        '  backend "s3" {',
        '    bucket  = "state-bkt"',
        '    encrypt = false',
        '  }',
        '}',
        '# Allow bucket/* comment must not blind subsequent resources',
        'resource "aws_kms_key" "unrotated" {',
        '  enable_key_rotation = false',
        '}',
        'resource "azurerm_role_assignment" "broad" {',
        '  role_definition_name = "Owner"',
        '}',
        'resource "google_compute_firewall" "multi_port_ssh" {',
        '  allow { protocol = "tcp"; ports = ["80", "22"] }',
        '  source_ranges = ["0.0.0.0/0"]',
        '}',
        'module "net" { source = "git::https://github.com/org/vpc.git?ref=main" }',
      ].join('\n'),
      'infra/terraform.tfstate': '{\n  "version": 4,\n  "terraform_version": "1.11.0",\n  "resources": []\n}\n',
      'k8s/secret.yaml': [
        'apiVersion: v1',
        'kind: Secret',
        'metadata:',
        '  name: db-creds',
        'stringData:',
        '  password: "synthetic-demo-value"',
      ].join('\n'),
      'k8s/deploy.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'spec:',
        '  template:',
        '    spec:',
        '      hostNetwork: true',
        '      containers:',
        '        - name: app',
        '          securityContext:',
        '            privileged: true',
        '            allowPrivilegeEscalation: true',
        '            runAsUser: 0',
        '            capabilities:',
        '              add: ["SYS_ADMIN"]',
        '            seccompProfile:',
        '              type: Unconfined',
        '      volumes:',
        '        - name: dockersock',
        '          hostPath:',
        '            path: /var/run/docker.sock',
        '        - name: hostetc',
        '          hostPath:',
        '            path: /etc',
      ].join('\n'),
      'k8s/rbac.yaml': [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: ClusterRole',
        'rules:',
        '  - apiGroups: [""]',
        '    resources: ["*"]',
        '    verbs: ["get"]',
      ].join('\n'),
      'k8s/binding.yaml': [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: ClusterRoleBinding',
        'metadata:',
        '  name: app-admin',
        'roleRef:',
        '  apiGroup: rbac.authorization.k8s.io',
        '  kind: ClusterRole',
        '  name: cluster-admin',
      ].join('\n'),
      'k8s/ingress.yaml': [
        'apiVersion: networking.k8s.io/v1',
        'kind: Ingress',
        'metadata:',
        '  annotations:',
        '    nginx.ingress.kubernetes.io/configuration-snippet: "more_set_headers X-Test: 1;"',
      ].join('\n'),
      'docker-compose.yml': [
        'services:',
        '  web:',
        '    image: app:1',
        '    network_mode: host',
        '  db:',
        '    image: postgres:17',
        '    ports:',
        '      - "5432:5432"',
      ].join('\n'),
      'Dockerfile': [
        'FROM node:latest',
        'ADD https://example.com/tool.tar.gz /tmp/',
        'USER root',
      ].join('\n'),
      '.github/workflows/pr.yml': [
        'on:',
        '  pull_request_target:',
        'permissions: write-all',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: thirdparty/action@main',
        '      - uses: thirdparty/mutable@v4',
        '      - run: |',
        '          echo "PR: ${{ github.event.pull_request.title }}"',
      ].join('\n'),
      '.gitlab-ci.yml': [
        'variables:',
        '  DOCKER_TLS_CERTDIR: ""',
      ].join('\n'),
      'gitops/project.yaml': [
        'apiVersion: argoproj.io/v1alpha1',
        'kind: AppProject',
        'spec:',
        '  clusterResourceWhitelist:',
        "    - group: '*'",
        "      kind: '*'",
      ].join('\n'),
    };

    const safeFixtures = {
      'infra/main.tf': [
        '# Never use http_tokens = "optional" or acl = "public-read"',
        '/* Block comment:',
        '   publicly_accessible = true',
        '*/',
        'data "aws_iam_policy_document" "deny_http" {',
        '  statement {',
        '    effect    = "Deny"',
        '    actions   = ["*"]',
        '    resources = ["*"]',
        '  }',
        '}',
        'resource "aws_launch_template" "ec2" {',
        '  metadata_options { http_tokens = "required" } // never http_tokens = "optional"',
        '}',
        'resource "aws_s3_bucket_public_access_block" "ok" {',
        '  block_public_acls       = true',
        '  block_public_policy     = true',
        '  ignore_public_acls      = true',
        '  restrict_public_buckets = true',
        '}',
        'resource "aws_db_instance" "db" {',
        '  storage_encrypted   = true',
        '  publicly_accessible = false',
        '}',
        'resource "aws_security_group" "web_https" {',
        '  ingress {',
        '    from_port   = 443',
        '    to_port     = 443',
        '    protocol    = "tcp"',
        '    cidr_blocks = ["0.0.0.0/0"]',
        '  }',
        '  egress {',
        '    from_port   = 0',
        '    to_port     = 0',
        '    protocol    = "-1"',
        '    cidr_blocks = ["0.0.0.0/0"]',
        '  }',
        '}',
        'resource "aws_lambda_function_url" "iam_fn" {',
        '  function_name      = "orders-api"',
        '  authorization_type = "AWS_IAM"',
        '}',
        'data "aws_iam_policy_document" "oidc_scoped" {',
        '  statement {',
        '    actions = ["sts:AssumeRoleWithWebIdentity"]',
        '    condition {',
        '      test     = "StringEquals"',
        '      variable = "token.actions.githubusercontent.com:sub"',
        '      values   = ["repo:acme/orders:environment:production"]',
        '    }',
        '  }',
        '}',
        'terraform {',
        '  backend "s3" {',
        '    bucket  = "state-bkt"',
        '    encrypt = true',
        '  }',
        '}',
        'resource "aws_kms_key" "main" {',
        '  enable_key_rotation = true',
        '}',
        'resource "google_compute_firewall" "deny_ssh" {',
        '  deny { protocol = "tcp"; ports = ["22"] }',
        '  source_ranges = ["0.0.0.0/0"]',
        '}',
        `# Docs example key ${awsDocExampleKey} and placeholder must not trigger`,
        `locals { doc_example = "${awsDocExampleKey}"; placeholder = "${awsPlaceholderKey}" }`,
        'module "net" { source = "git::https://github.com/org/vpc.git?ref=0123456789abcdef0123456789abcdef01234567" }',
      ].join('\n'),
      'Dockerfile': [
        'FROM node:22-alpine AS builder',
        'USER root',
        'RUN npm ci && npm run build',
        'FROM gcr.io/distroless/nodejs22-debian12@sha256:0000000000000000000000000000000000000000000000000000000000000000',
        'USER 65532:65532',
      ].join('\n'),
      'app.dockerfile': [
        'FROM alpine:latest@sha256:0000000000000000000000000000000000000000000000000000000000000000',
        'USER root',
        'RUN chown -R 10001:10001 /app',
        'USER 10001',
      ].join('\n'),
      'config/app.json': '{"feature": "demo", "encrypted": false}\n',
      'k8s/sops_secret.yaml': [
        'apiVersion: v1',
        'kind: Secret',
        'metadata:',
        '  name: db-creds',
        'data:',
        '  password: ENC[AES256_GCM,data:abc]',
        'sops:',
        '  version: "3.9.0"',
      ].join('\n'),
      'infra/storage.bicep': [
        '// Never allowBlobPublicAccess: true or supportsHttpsTrafficOnly: false',
        "resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
        "  name: 'stsecure01'",
        '  properties: {',
        '    allowBlobPublicAccess: false',
        '    supportsHttpsTrafficOnly: true',
        '  }',
        '}',
      ].join('\n'),
      'k8s/deploy.yaml': [
        '# Avoid privileged: true and hostNetwork: true',
        'apiVersion: apps/v1',
        'kind: Deployment',
        'spec:',
        '  template:',
        '    spec:',
        '      automountServiceAccountToken: false',
        '      containers:',
        '        - name: app',
        '          securityContext:',
        '            runAsNonRoot: true',
        '            runAsUser: 10001',
        '            allowPrivilegeEscalation: false',
        '            readOnlyRootFilesystem: true',
        '            capabilities:',
        '              drop: ["ALL"]',
        '            seccompProfile:',
        '              type: RuntimeDefault',
        '      volumes:',
        '        - name: tmp',
        '          emptyDir: {}',
      ].join('\n'),
      'k8s/ingress.yaml': [
        'apiVersion: networking.k8s.io/v1',
        'kind: Ingress',
        'spec:',
        '  rules:',
        '    - http:',
        '        paths:',
        '          - path: /',
        '            pathType: Prefix',
      ].join('\n'),
      'k8s/binding.yaml': [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: RoleBinding',
        'roleRef:',
        '  apiGroup: rbac.authorization.k8s.io',
        '  kind: Role',
        '  name: app-reader',
      ].join('\n'),
      'docker-compose.yml': [
        'services:',
        '  db:',
        '    image: postgres:17',
        '    ports:',
        '      - "127.0.0.1:5432:5432"',
        '  web:',
        '    image: app:1',
        '    ports:',
        '      - "8080:8080"',
      ].join('\n'),
      'gitops/project.yaml': [
        'apiVersion: argoproj.io/v1alpha1',
        'kind: AppProject',
        'spec:',
        '  clusterResourceWhitelist: []',
      ].join('\n'),
      'gitops/appset.yaml': [
        'apiVersion: argoproj.io/v1alpha1',
        'kind: ApplicationSet',
        'metadata:',
        '  name: preview-envs',
      ].join('\n'),
      'k8s/policy-exception.yaml': [
        'apiVersion: kyverno.io/v2',
        'kind: PolicyException',
        'metadata:',
        '  name: scoped-exception',
      ].join('\n'),
      '.github/workflows/ci.yml': [
        'on: [pull_request]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd',
        '      - env:',
        '          PR_TITLE: ${{ github.event.pull_request.title }}',
        '        run: printf "%s\\n" "$PR_TITLE"',
      ].join('\n'),
      'tests/bad.tf': 'resource "aws_db_instance" "t" { publicly_accessible = true }\n',
    };

    for (const [rel, content] of Object.entries(vulnFixtures)) {
      const full = path.join(vulnDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    for (const [rel, content] of Object.entries(safeFixtures)) {
      const full = path.join(safeDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }

    const vulnInv = buildInventory(vulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const safeInv = buildInventory(safeDir, { maxEntries: 0, maxRedFlags: 0 });
    const safeWithTests = scanRedFlags(safeDir, { maxRedFlags: 0, includeTests: true });

    const expectedIds = RED_FLAG_RULES.map((r) => r.id);
    const hitIds = new Set(vulnInv.red_flags.map((rf) => rf.id));
    for (const id of expectedIds) {
      assert(hitIds.has(id), `triggered red flag rule ${id}`);
    }
    assert(vulnInv.detected_stacks.includes('terraform'), 'detected terraform stack');
    assert(vulnInv.detected_stacks.includes('aws'), 'detected aws stack');
    assert(vulnInv.detected_stacks.includes('gcp'), 'detected gcp stack');
    assert(vulnInv.detected_stacks.includes('azure'), 'detected azure stack');
    assert(vulnInv.detected_stacks.includes('kubernetes'), 'detected kubernetes stack');
    assert(vulnInv.detected_stacks.includes('docker'), 'detected docker stack');
    assert(vulnInv.detected_stacks.includes('github_actions'), 'detected github_actions stack');
    assert(vulnInv.detected_stacks.includes('gitlab_ci'), 'detected gitlab_ci stack');
    assert(vulnInv.detected_stacks.includes('gitops'), 'detected gitops stack');
    assert(vulnInv.recommended_resources.length === 6, 'recommended_resources covers all 6 cloud resources');

    assert(vulnInv.paths_are_untrusted_data === true, 'inventory marks paths_are_untrusted_data');
    assert(
      safeInv.entry_points.some((ep) => ep.file === 'gitops/appset.yaml' && ep.categories.includes('cicd_or_gitops_pipeline')) &&
        safeInv.entry_points.some((ep) => ep.file === 'k8s/policy-exception.yaml' && ep.categories.includes('k8s_or_container_workload')),
      'surfaces ArgoCD ApplicationSet and Kyverno PolicyException as Pass 2 entry points with 0 FP'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'tf_sg_open_admin_or_db_port').length >= 2,
      'multi-port GCP firewall list ports = ["80", "22"] is flagged alongside AWS SG'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'gha_unpinned_mutable_action_branch').length === 2,
      'flags both @main and mutable @v4 action tag'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'cloud_legacy_metadata_imds_enabled').length >= 2,
      'flags both AWS IMDSv1 http_tokens=optional and GCP disable-legacy-endpoints=false'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'tf_s3_public_acl_or_access_block_disabled').length >= 2,
      'flags both S3 public ACL and disabled Public Access Block'
    );
    assert(
      vulnInv.red_flags.some((rf) => rf.id === 'cloud_hardcoded_provider_secret' && rf.rule === 'CLD-13'),
      'flags hardcoded AWS AKIA key in Terraform (CLD-13)'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'dockerfile_latest_or_final_root').length === 2,
      'flags both Dockerfile FROM :latest and final-stage USER root (CLD-12)'
    );
    assert(
      vulnInv.red_flags.some((rf) => rf.id === 'tf_kms_rotation_or_kv_purge_disabled' && rf.rule === 'CLD-13'),
      'HCL # /* comment does not blind subsequent enable_key_rotation = false (CLD-13)'
    );
    assert(safeInv.total_red_flags === 0, `hardened cloud fixtures yield 0 false positives (got ${safeInv.total_red_flags})`);
    assert(safeInv.red_flags_skipped_test_files === 1, 'default scan skips tests/bad.tf');
    assert(safeWithTests.total_red_flags === 1, 'includeTests scans tests/bad.tf');

    assert(isValidCloudRule('CLD-01') && isValidCloudRule('CLD-16'), 'valid CLD-01..16 accepted');
    assert(!isValidCloudRule('CLD-00') && !isValidCloudRule('CLD-17') && !isValidCloudRule('SEC-01'), 'invalid rules rejected');

    const validFinding = validateFindings(
      {
        findings: [
          {
            id: 'C-01',
            rule: 'CLD-02',
            status: 'EXPLOITABLE',
            severity: 'HIGH',
            location: 'infra/main.tf:18',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'EC2 launch template exposes IMDSv1 metadata endpoint',
              data_flow: 'SSRF GET request reaches 169.254.169.254 without IMDSv2 token',
              failed_control: 'metadata_options sets http_tokens = "optional" instead of "required"',
              impact: 'Attacker harvests instance IAM role credentials for lateral cloud access',
            },
          },
        ],
      },
      { rootDir: vulnDir }
    );
    assert(validFinding.valid && validFinding.locations_verified, 'valid EXPLOITABLE cloud finding passes with --root');

    const commentFinding = validateFindings(
      {
        findings: [
          {
            id: 'C-02',
            rule: 'CLD-02',
            status: 'EXPLOITABLE',
            severity: 'HIGH',
            location: 'infra/main.tf:1',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'Comment line in Terraform file',
              data_flow: 'No active resource config on comment line',
              failed_control: 'Must reject comment-only EXPLOITABLE finding',
              impact: 'Prevents false-positive citations pointing to comments',
            },
          },
        ],
      },
      { rootDir: safeDir }
    );
    assert(!commentFinding.valid, 'rejects EXPLOITABLE finding pointing to # comment line in .tf');

    const noRootReq = validateFindings({ findings: [] }, { requireRoot: true });
    assert(!noRootReq.valid, 'requireRoot rejects missing rootDir');

    const missingInv = buildInventory(path.join(tmpDir, 'nonexistent-dir'));
    assert(
      missingInv.coverage.complete === false &&
        missingInv.coverage.skipped_dirs.some((d) => d.path === '.' && d.reason === 'unreadable'),
      'missing target sets coverage.complete=false and records unreadable root dir'
    );

    const mcDir = path.join(tmpDir, 'multicloud');
    fs.mkdirSync(mcDir, { recursive: true });
    fs.writeFileSync(path.join(mcDir, 'main.bicep'), "resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {}\n");
    const mcInv = buildInventory(mcDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      mcInv.detected_stacks.includes('azure') &&
        mcInv.recommended_resources.includes('resources/stacks/gcp-azure-multicloud.md'),
      'recommends resources/stacks/gcp-azure-multicloud.md on GCP/Azure repos'
    );
    assert(
      !computeRecommendedResources(['aws', 'terraform']).includes('resources/stacks/gcp-azure-multicloud.md'),
      'does not recommend gcp-azure-multicloud.md on AWS-only repos'
    );

    // Committed .pem, .aws/credentials, .p12 binary credential container, and walked vs scanned counts
    const credCloudDir = path.join(tmpDir, 'cloud-creds-coverage');
    fs.mkdirSync(path.join(credCloudDir, '.aws'), { recursive: true });
    fs.writeFileSync(path.join(credCloudDir, 'jwt-signing-key.pem'), `${'-----BEGIN RSA ' + 'PRIVATE KEY-----'}\nMIIEowIBAAKCAQEA\n`);
    fs.writeFileSync(
      path.join(credCloudDir, '.aws', 'credentials'),
      `[default]\naws_access_key_id = ${'AKIA' + 'Q3EXAMPL' + '7K2M9TXB'}\naws_secret_access_key = prodSecretKeyValue991122334455\n`
    );
    fs.writeFileSync(path.join(credCloudDir, 'cert.p12'), Buffer.from([0x30, 0x82, 0x01, 0x00]));
    const credCloudInv = buildInventory(credCloudDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      credCloudInv.total_files_walked === 3 &&
        credCloudInv.total_files_scanned === 2 &&
        credCloudInv.coverage.complete === false &&
        credCloudInv.coverage.skipped_files.some((f) => f.file === 'cert.p12' && f.reason === 'binary_credential_file') &&
        credCloudInv.red_flags.some((rf) => rf.file === 'jwt-signing-key.pem' && rf.id === 'cloud_hardcoded_provider_secret') &&
        credCloudInv.red_flags.filter((rf) => rf.file === '.aws/credentials' && rf.id === 'cloud_hardcoded_provider_secret').length === 2,
      'cloud-guard flags .pem and .aws/credentials secrets, separates walked vs scanned, and marks .p12 binary_credential_file'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    [
      'Usage:',
      '  node cloud-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--include-tests] [--fail-on-red-flags]',
      '  node cloud-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]',
      '  node cloud-guard.cjs self-test',
    ].join('\n')
  );
}

function main() {
  const [, , command, ...rest] = process.argv;
  if (!command || command === '--help' || command === '-h') {
    printUsage();
    process.exit(command ? 0 : 1);
  }

  if (command === 'inventory') {
    let targetDir = '.';
    let targetDirSet = false;
    let maxEntries = 200;
    let maxRedFlags = 100;
    let maxFiles = DEFAULT_MAX_FILES;
    let includeTests = false;
    let failOnRedFlags = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--include-tests') {
        includeTests = true;
      } else if (arg === '--fail-on-red-flags') {
        failOnRedFlags = true;
      } else if (arg === '--max-entries') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-entries.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-entries value (expected non-negative integer).');
          process.exit(1);
        }
        maxEntries = parsed;
      } else if (arg === '--max-red-flags') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-red-flags.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-red-flags value (expected non-negative integer).');
          process.exit(1);
        }
        maxRedFlags = parsed;
      } else if (arg === '--max-files') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-files.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-files value (expected non-negative integer).');
          process.exit(1);
        }
        maxFiles = parsed;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      } else if (!targetDirSet) {
        targetDir = arg;
        targetDirSet = true;
      } else {
        console.error(`Unexpected extra argument for inventory: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      }
    }
    const resolvedTarget = path.resolve(targetDir || '.');
    try {
      if (!fs.statSync(resolvedTarget).isDirectory()) {
        console.error(`Invalid inventory target "${sanitizeOutputPath(targetDir)}": not a directory.`);
        process.exit(1);
      }
    } catch {
      console.error(`Invalid inventory target "${sanitizeOutputPath(targetDir)}": directory does not exist or is not accessible.`);
      process.exit(1);
    }
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, maxFiles, includeTests });
    console.log(JSON.stringify(result, null, 2));
    if (failOnRedFlags && result.total_red_flags > 0) process.exitCode = 2;
  } else if (command === 'validate') {
    let findingsPath = null;
    let rootDir = null;
    let requireRoot = true;
    let requireSnippet = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--require-root') {
        requireRoot = true;
      } else if (arg === '--allow-unverified-locations') {
        requireRoot = false;
      } else if (arg === '--require-snippet') {
        requireSnippet = true;
      } else if (arg === '--root') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --root.');
          process.exit(1);
        }
        rootDir = nextVal;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for validate: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      } else if (!findingsPath) {
        findingsPath = arg;
      } else {
        console.error(`Unexpected extra argument for validate: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      }
    }
    if (!findingsPath) {
      printUsage();
      process.exit(1);
    }
    const targetFile = path.resolve(findingsPath);
    let raw;
    try {
      const st = fs.statSync(targetFile);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
        throw new Error(`Findings file must be a regular file <= ${MAX_FILE_BYTES} bytes`);
      }
      raw = JSON.parse(fs.readFileSync(targetFile, 'utf8').replace(/^\uFEFF/, ''));
    } catch (err) {
      console.error(JSON.stringify({ valid: false, errors: [`Failed to read/parse JSON: ${sanitizeOutputPath(err.message)}`] }, null, 2));
      process.exit(1);
    }
    const result = validateFindings(raw, { rootDir, requireRoot, requireSnippet });
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'self-test') {
    runSelfTest();
  } else {
    printUsage();
    process.exit(1);
  }
}

const SHARED_CONTRACT = {
  MAX_FILE_BYTES,
  MAX_LINE_LENGTH,
  DEFAULT_MAX_FILES,
  MIN_TRACE_LINK_CHARS,
  MIN_CODE_SNIPPET_CHARS,
  MAX_COVERAGE_LIST,
  QUIET_IGNORE_DIRS: [...QUIET_IGNORE_DIRS].sort(),
  BINARY_CREDENTIAL_EXTS: [...BINARY_CREDENTIAL_EXTS].sort(),
  TRACE_LINKS: [...TRACE_LINKS],
  COVERAGE_NOTE,
  UNSCANNED_LANGUAGE_EXTS,
};

module.exports = {
  buildInventory,
  scanRedFlags,
  validateFindings,
  computeRecommendedResources,
  isValidCloudRule,
  isTestOrFixturePath,
  stripInlineComment,
  maskMultilineBlockComments,
  maskDiagnosticMessageStrings,
  maskDiagnosticLines,
  sanitizeOutputPath,
  selectPrioritizedRedFlags,
  checkTraceQuality,
  SHARED_CONTRACT,
  ENTRY_POINT_PATTERNS,
  RED_FLAG_RULES,
};

if (require.main === module) {
  main();
}
