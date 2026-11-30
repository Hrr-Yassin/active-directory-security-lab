# Northstar Instruments

Fictional enterprise requirements for the isolated ADIE validation scope.

## Organizational design

REQ ORG-01 | IT Architecture | OU InstrumentLab: Dedicated directory boundary for pilot identities
REQ ORG-02 | Human Resources | OU InstrumentLab/Operators: Fictional pilot operators
REQ IAM-01 | IT Operations | GROUP InstrumentLab/Calibration: Calibration approval role
REQ IAM-02 | IT Operations | GROUP InstrumentLab/Engineering: Engineering access role
REQ HR-01 | Human Resources | USER InstrumentLab/Operators/ALinPilot: Fictional calibration operator

## Business access

REQ ACC-01 | Calibration Manager | ADD USER InstrumentLab/Operators/ALinPilot TO InstrumentLab/Calibration
REQ ACC-02 | Security Control Owner | REMOVE USER InstrumentLab/Operators/ALinPilot FROM InstrumentLab/Calibration
REQ ACC-03 | Engineering Manager | ADD GROUP InstrumentLab/Calibration TO InstrumentLab/Engineering
REQ FS-01 | | DESIGN resource Calibration archive: Access is limited to an approved Calibration role and the archive owner must attest effective access.

## Administrative security

REQ GOV-01 | Security Officer | DESIGN delegation Pilot administration: Help desk may request resets only for designated test identities after approval.
REQ SEC-01 | Security Officer | DESIGN authentication Privileged access: Require a separate privileged identity and validate effective authentication in a pilot.
REQ GPO-01 | Endpoint Engineering | DESIGN gpo Pilot station audit: Confirm the effective audit requirements with the workstation owner.

Audit events must be retained according to the business department's policy.
