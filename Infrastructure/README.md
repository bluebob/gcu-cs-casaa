# Infrastructure Readme

This directory tree contains the infrastructure setup required for the project, excepting:

a. the Proxmox VM setup

b. the RKE2 setup

## Directories

### automation
Very messy - top level contains various prompt and documentation files, plus a windmill directory

#### windmill directory
Dump of the working tree, various shell scripts and documentation files plus the following directories

##### dbwork
Data dump from Google Artifact Registry for the two benchmark suites along with a couple of
miscallenous files 

##### docker
Docker build setup for the local Grype container

##### extract
Data extractor for Trivy, can be ignored

##### k8s
Kubernetes resource definition files

##### shared
Shared database helper - not sure where this is used

##### templates
Kaniko template files - can be ignored

##### workflows
Core directory - the windmil workflow definition files

----
### labs
Infrastructure-as-Code setup of the namespaces in RKE2 and other setup required for the lab environments

----
### windmill
Windmill deployment via helm
