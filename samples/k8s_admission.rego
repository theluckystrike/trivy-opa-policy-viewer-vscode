# Sample OPA Rego v1 Kubernetes admission policy
package k8s.admission

import rego.v1

default allow := false

deny contains msg if {
  input.request.kind.kind == "Pod"
  some container in input.request.object.spec.containers
  container.securityContext.privileged == true
  msg := sprintf("Privileged container not allowed: %s", [container.name])
}

warn contains msg if {
  input.request.kind.kind == "Pod"
  some container in input.request.object.spec.containers
  endswith(container.image, ":latest")
  msg := sprintf("Avoid mutable :latest image tag: %s", [container.image])
}

allow if {
  count(deny) == 0
}
