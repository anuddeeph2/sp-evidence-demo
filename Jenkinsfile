// Fictional demo. Test: send the latest CodeQL analysis (SARIF) from GitHub to the Unify Security Center.
// Docs: CloudBees Unify "Configure CI security scanning" (registerSecurityScan, format sarif, scanner CodeQL).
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
    REPO = 'anuddeeph2/sp-evidence-demo'
    // Jenkins credential (username + token). Needs read access to Code scanning alerts.
    GH_CRED_ID = 'github-credentials'
  }
  stages {
    stage('Fetch CodeQL SARIF from GitHub') {
      steps {
        container('curl') {
          withCredentials([usernamePassword(credentialsId: env.GH_CRED_ID, usernameVariable: 'GH_USER', passwordVariable: 'GH_TOKEN')]) {
            sh '''
              set -eu
              umask 077
              # token goes through a 0600 curl config file, not process arguments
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
    stage('Register CodeQL scan in Unify') {
      steps {
        registerSecurityScan(artifacts: 'codeql*.sarif', format: 'sarif', scanner: 'CodeQL', archive: true)
      }
    }
  }
  post {
    always { sh 'rm -f .curl-cfg analyses.json' }
  }
}
