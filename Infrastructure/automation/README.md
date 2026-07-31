# Directory contents

- claude_code_prompt_windmill_workflow.md - prompt used with claude-code to generate the Windmill workflow. This approach was taken after a PoC where a finding was that the Windmill API seemed to be in a state of flux. So Specification Driven Development (SDD) would allow easier maintenance of the workflow.
- create_detail_table.sql - schema definition file for the detail table, the schema for the main results table is in the windmill directory
- cve-collection.md - SDD instructions for the detail table build
- gemini-changes.md - the initial deployment of the Grype workflow failed and as an experiment, Gemini command line was asked to fix the workflow, documenting it's problem diagnosis and it's fixes.
- implementation_plan.md - initial implementation of detail table was flawed. Gemini-cli was asked to review and fix the workflow. This document is the feedback from that process.
- project_state_summary210526.md - summary document of project prior to completing the write up.
- readme-cve-collection.md - generated from `cvd-collection.md`
- README.md - this document
- windmill - main directory
- Workflow-Explanation.md - notes on the Windmill workflow that was used to guide building of the animation in the presentation.
