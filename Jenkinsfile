// Fictional demo. Send the latest CodeQL analysis (SARIF) from GitHub to the Unify Security Center.
// Path used: Unify Run API (create run, attach SARIF, finalize), because the native registerSecurityScan step
// answered errorCode=5 / HTTP 404 for this component (see STEPS-evidence-codeql-dependabot.md).
// Run API source: wrapper adapted from reference-templates/.../run-api/unify-integration.groovy (live-tested 2026-10-30).
// NOTE: the Run API paths are not in the public CloudBees docs pages we could read; treat as an unsupported workaround.

def callUnify(method, path, Map opts = [:]) {
  def tag      = path.toString().replaceAll('[^A-Za-z0-9]', '_')
  def respFile = "${env.WORKSPACE}/.unify-resp-${tag}.json"
  def bodyFile = "${env.WORKSPACE}/.unify-body-${tag}.json"
  def authCfg  = "${env.WORKSPACE}/.unify-auth-${tag}.cfg"
  def dataArgs = ''
  if (opts.json != null) {
    writeFile file: bodyFile, text: opts.json
    dataArgs = "-H 'Content-Type: application/json' -d @${bodyFile}"
  } else if (opts.jsonFile) {
    dataArgs = "-H 'Content-Type: application/json' -d @${opts.jsonFile}"
  } else if (opts.formFile) {
    dataArgs = "-F 'file=@${opts.formFile}'"
    for (k in (opts.formFields ?: [:]).keySet()) { dataArgs += " -F '${k}=${opts.formFields[k]}'" }
  }
  // token goes through a 0600 curl config file written from the bound credential, never into process arguments
  def httpCode = sh(script: """
      trap "rm -f '${authCfg}'" EXIT
      (umask 077; printf 'header = "Authorization: Bearer %s"\\n' "\$UNIFY_TOKEN" > '${authCfg}')
      curl -sS --connect-timeout 10 --max-time 120 -K '${authCfg}' -o '${respFile}' -w '%{http_code}' -X ${method} \\
        '${env.UNIFY_API_BASE}${path}' ${dataArgs}
    """, returnStdout: true).trim()
  def respBody = fileExists(respFile) ? readFile(respFile) : ''
  sh "rm -f '${bodyFile}' '${authCfg}' '${respFile}'"
  echo "Unify API ${method} ${path} -> HTTP ${httpCode}"
  if (!(httpCode ==~ /^2\d\d$/)) {
    error("Unify API ${method} ${path} failed with HTTP ${httpCode}: ${respBody}")
  }
  return respBody
}

def extractJsonField(json, field) {
  def f = "${env.WORKSPACE}/.unify-extract.json"
  writeFile file: f, text: json
  return sh(script: "grep -o '\"${field}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"' '${f}' | head -1 | sed -E 's/.*:[[:space:]]*\"//; s/\"\$//'", returnStdout: true).trim()
}

def nowUtc() { return sh(script: "date -u '+%Y-%m-%dT%H:%M:%SZ'", returnStdout: true).trim() }

pipeline {
  agent {
    kubernetes {
      yaml '''
apiVersion: v1
kind: Pod
spec:
  serviceAccountName: jenkins-agents
  securityContext: {runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000}
  containers:
  - name: curl
    image: curlimages/curl:8.11.1
    command: ["sleep"]
    args: ["infinity"]
    resources:
      requests: {cpu: 50m, memory: 64Mi}
'''
    }
  }
  options { disableConcurrentBuilds() }
  environment {
    REPO           = 'anuddeeph2/sp-evidence-demo'
    GH_CRED_ID     = 'github-credentials'                              // Jenkins credential with code-scanning read access (verified 2026-11-30)
    COMPONENT_ID   = 'd2982181-865e-46ef-97e5-a81676667e19'            // Unify component sp-evidence-demo (org sp-digital)
    UNIFY_API_BASE = 'https://api.cloudbees.io'
    UNIFY_TOKEN    = credentials('cloudbees-unify-api-token')          // secret text (verified 2026-11-30)
  }
  stages {
    stage('Fetch CodeQL SARIF from GitHub') {
      steps {
        container('curl') {
          withCredentials([usernamePassword(credentialsId: env.GH_CRED_ID, usernameVariable: 'GH_USER', passwordVariable: 'GH_TOKEN')]) {
            sh '''
              set -eu
              umask 077
              printf 'header = "Authorization: Bearer %s"\\n' "$GH_TOKEN" > .curl-cfg
              CODE=$(curl -sS -K .curl-cfg -G -H "Accept: application/vnd.github+json" \\
                --data-urlencode "ref=refs/heads/${BRANCH_NAME}" --data-urlencode "per_page=1" \\
                -o analyses.json -w '%{http_code}' "https://api.github.com/repos/${REPO}/code-scanning/analyses")
              echo "list analyses: HTTP ${CODE}"
              [ "${CODE}" = "200" ] || { echo "GitHub refused the analyses call (token scope?)"; rm -f .curl-cfg; exit 1; }
              ID=$(sed -n 's/^ *"id": *\\([0-9][0-9]*\\).*/\\1/p' analyses.json | head -n 1)
              [ -n "${ID}" ] || { echo "No CodeQL analysis found for ${BRANCH_NAME}"; rm -f .curl-cfg; exit 1; }
              echo "latest analysis id: ${ID}"
              CODE=$(curl -sS -K .curl-cfg -H "Accept: application/sarif+json" \\
                -o "codeql-${ID}.sarif" -w '%{http_code}' "https://api.github.com/repos/${REPO}/code-scanning/analyses/${ID}")
              echo "download sarif: HTTP ${CODE}"
              rm -f .curl-cfg analyses.json
              [ "${CODE}" = "200" ] || { echo "SARIF download failed"; exit 1; }
              echo "SARIF bytes: $(wc -c < "codeql-${ID}.sarif")  results: $(grep -o '"ruleId"' "codeql-${ID}.sarif" | wc -l)"
            '''
          }
        }
      }
    }
    stage('Publish CodeQL SARIF to Unify (Run API)') {
      steps {
        container('curl') {
          script {
            def sarif = sh(script: "ls codeql-*.sarif | head -n 1", returnStdout: true).trim()
            def body = groovy.json.JsonOutput.toJson([
              scmRef      : "refs/heads/${env.BRANCH_NAME}",
              workflowName: env.JOB_NAME,
              toolType    : 'JENKINS',
              url         : env.BUILD_URL,
              trigger     : 'PUSH',
              actorName   : 'jenkins',
              status      : 'STARTED',
              startedAt   : nowUtc(),
              commitSha   : (env.GIT_COMMIT ?: ''),
              runNumber   : env.BUILD_NUMBER.toInteger()
            ])
            def runId = extractJsonField(callUnify('POST', "/v4/components/${env.COMPONENT_ID}/runs", [json: body]), 'runId')
            if (!runId) { error('Unify createRun returned no runId') }
            echo "Unify run id: ${runId}"
            try {
              def resultsPath = "/v4/components/${env.COMPONENT_ID}/runs/${runId}/security-results"
              def accepted = ''
              // Variant A: multipart upload plus scanner and format fields (plain multipart gave 202 but no CodeQL tool in the Security Center)
              try {
                callUnify('POST', resultsPath, [formFile: "${env.WORKSPACE}/${sarif}", formFields: [scanner: 'CodeQL', format: 'sarif']])
                accepted = 'A (multipart + scanner/format fields)'
              } catch (e) {
                echo "VARIANT A failed: ${e.message}"
              }
              // Variant B: JSON with snake_case names (camelCase securityResults gave HTTP 400 "security_results are required")
              if (!accepted) {
                withEnv(["SARIF=${sarif}"]) {
                  sh '''
                    set -eu
                    {
                      printf '{"security_results":[{"file":"%s","generated_at":"%s","format":"sarif","scanner":"CodeQL","report":"' "$SARIF" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
                      base64 -w 0 "$SARIF"
                      printf '"}]}'
                    } > .unify-sarif-body.json
                    echo "request body bytes: $(wc -c < .unify-sarif-body.json)"
                  '''
                }
                try {
                  callUnify('POST', resultsPath, [jsonFile: "${env.WORKSPACE}/.unify-sarif-body.json"])
                  accepted = 'B (JSON snake_case)'
                } catch (e) {
                  echo "VARIANT B failed: ${e.message}"
                }
              }
              if (!accepted) { error('All upload variants failed') }
              echo "ACCEPTED VARIANT: ${accepted}"
              // diagnostic: what did Unify store for this run?
              def stored = callUnify('GET', "/v4/components/${env.COMPONENT_ID}/runs/${runId}/security-results")
              writeFile file: "${env.WORKSPACE}/.unify-findings.json", text: stored
              sh '''
                echo "stored findings response bytes: $(wc -c < .unify-findings.json)"
                grep -o '"toolName"[[:space:]]*:[[:space:]]*"[^"]*"' .unify-findings.json | sort | uniq -c || echo "no toolName entries"
              '''
              callUnify('PATCH', "/v4/components/${env.COMPONENT_ID}/runs/${runId}",
                        [json: groovy.json.JsonOutput.toJson([status: 'SUCCEEDED', endedAt: nowUtc()])])
            } catch (e) {
              callUnify('PATCH', "/v4/components/${env.COMPONENT_ID}/runs/${runId}",
                        [json: groovy.json.JsonOutput.toJson([status: 'FAILED', endedAt: nowUtc()])])
              throw e
            }
          }
        }
      }
    }
  }
  post {
    always { sh 'rm -f .curl-cfg analyses.json .unify-*' }
  }
}
