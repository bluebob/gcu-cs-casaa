# Project Build Specification

## Overview

1. Require a project environment for each test case in k8s.
2. Each project environment should be a namespace in the k8s cluster containing a Harbor registry.
3. The Harbor registry should use the dedicated PostgreSQL database on pgdb1 where possible, and if local storage is required then a PVC on csi-rbd-sc can be used - the backing storage behind this has about 1TB of space, so a configuration suitable for light use should be used.
4. if possible an ingress should be defined to the Harbor ui on url https://{test case}-harbor.example.com, using the existing Traefik ingress controller, the existing Grafana instance can be used as guidance for this.
5. Harbor should have a suitable login account setup, with the password set to the name of the test case, if there is no set username, then use 'admin'.
6. Harbor instances should be capable of being used to upload Docker containers to.
7. The k8s cluster has Prometheus metrics enabled, so if there are other metrics in Harbor then these should be enabled. 
8. Test cases are as follows:
  a. Clair
  b. Trivy
  c. Anchore
  d. OpenSCAP
(lowercase versions of these names should be used for object naming)

## Expected outputs
The outputs for this should be infrastructure-as-code files (Terraform preferred, although Ansible is also available) to spin up the project environments as defined in the previous sections. These files will be in the same directory as this specification.

A Markdown file containing implementation instructions should also be generated. Again, this file will be in the same directory as this specification.

Best practices should be followed when implementing the project environments:
* user credentials/passwords should NOT be placed in the build manifests, these should be separate so they can be kept from being committed to git
* if the recommended route to deploy Harbor etc is via helm chart rather than k8s manifest, then that should be used 
* if scanners can be integrated with Harbor, then that should be done - AND DOCUMENTED
* latest stable/production versions of applications should be used
* resource settings should be those recommended for light use

UNDER NO CIRCUMSTANCES SHOULD THE OUTPUT FILES BE APPLIED - THE USER WILL DO THAT AFTER REVIEWING THE OUTPUTS

## Credentials
Credentials for the database are available in credentials.md.

## k8s access
If extra information about the k8s cluster is required, then kubectl may be run IN READ ONLY MODE. Under no circumstances should kubectl be run in write mode.
