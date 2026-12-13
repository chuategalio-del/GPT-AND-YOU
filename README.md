# GPT AND YOU — Remote Code Bridge

A controlled gateway for inspecting a Google Apps Script project and preparing Founder-approved source changes.

## Safety model

- Read access and write access are separate capabilities.
- Source changes are proposals first; applying them requires explicit Founder approval.
- Before any source update, the gateway must capture a full source snapshot and verify that the live project has not changed since the proposal was created.
- Secrets are supplied only through the deployment environment, never committed to this repository.

## Status

Initial repository bootstrap. No deployment has been triggered. See the implementation branch for the service foundation and setup instructions.
