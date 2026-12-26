package store

import "time"

// CommitChange is one row of clearance_commit_changes: a commit whose registration was answered with a change that is not the
// commit's own, because the tree was already cleared or the Terraform plan already registered. It says nothing else: the state,
// the people and the token are the change's own, and so is what it was registered for.
type CommitChange struct {
	Repo, Head, Env, App, Cluster string
	Target                        string // the kind and, for a plan, its workspace, as the gate encodes them
	ChangeID                      string
	At                            time.Time // when the commit was registered
}

// DeploymentRequest is one row of clearance_deployment_requests: a deployment GitHub asked about, the commit it is of and the
// change that keeps its entry (the change's deployments). There is one row for each request, for good.
type DeploymentRequest struct {
	Repo         string
	RunID        int64
	Environment  string
	DeploymentID int64 // GitHub's id of the deployment; 0 when the request is known by its run and environment only
	Head         string
	ChangeID     string
	At           time.Time
}
