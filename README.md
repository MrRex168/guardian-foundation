# Project Guardian Foundation

![Teal shield with a guiding star above a child sheltered by two arms](assets/guardian.svg)

<p align="center"><strong>Building technology to protect every child, everywhere.</strong><br>
Protect children. Support victims. Disrupt criminal networks.</p>

## Our Mission

Every child deserves to grow up safe, protected and free from exploitation.

Crimes against children cross borders. Criminal networks exploit emerging technologies and adapt to gaps in protection. Too many crimes go undetected. Too many victims suffer in silence. Organisations working to help often lack the technology and resources they need.

**Protecting children should not depend on where they live or what their country can afford.**

Project Guardian is a free, open-source initiative. We want developers, researchers, child protection organisations and authorised law enforcement agencies to build safeguarding systems together.

Our mission is to help them prevent harm, recognise threats without relying solely on a child coming forward, and connect children and survivors with support. We aim to improve intelligence for lawful investigations, support authorised efforts to identify perpetrators and disrupt criminal networks, and advance justice, recovery and long-term protection.

> **Version 1.0.0 · Offline developer foundation**<br>
> Guardian is a developer foundation verified offline with fictional examples. It does not detect crimes, identify people or invoke live AI. Operational use requires separate validation, lawful authority, security controls and human oversight.

**Immediate danger?** Contact local emergency services. For other real concerns, contact qualified child protection authorities. Never submit case details here.

[Mission pillars](#seven-pillars-one-mission) · [Technology](#shared-technology-global-potential) · [Applications](#what-developers-can-build) · [Get started](#build-your-first-guardian-application) · [Contribute](CONTRIBUTING.md)

## What is Project Guardian?

Project Guardian Foundation is a modular, self-hostable, provider-neutral Python library. It gives independent teams shared tools for checking evidence, coordinating components and controlling changes. Each adopter owns its application logic, infrastructure, data, model choices and decisions.

Guardian runs no central intelligence, investigation, emergency or commercial SaaS service.

## What we aim to address

These are humanitarian and research priorities. The library ships no detectors for these harms.

| Priority | Concerns |
|---|---|
| Online safety | Grooming and predatory behaviour, cyberbullying, harassment and psychological abuse |
| Sexual exploitation | Child sexual abuse and exploitation, child sexual abuse material (CSAM), sextortion, blackmail and coercion |
| Safety at home | Physical abuse, neglect and domestic violence affecting children |
| Wellbeing | Self-harm and suicide risks, including online encouragement or coercion. Children need support even when no crime is involved. |
| Exploitation and movement | Child trafficking, abduction, forced labour, modern slavery and forced criminal activity |
| Organised crime | Cross-border criminal networks and financial networks that facilitate exploitation |
| Emerging threats | AI-generated abusive material, deepfakes, impersonation, AI-enabled exploitation and new forms of harm |

## Seven pillars. One mission.

![Seven equally important pillars connected by one purpose, every child’s safety.](assets/pillars.svg)

| Pillar | Humanitarian objective |
|---|---|
| **Prevention** | Reduce risks before harm occurs. |
| **Protection** | Help vulnerable children reach safe, appropriate assistance. |
| **Detection** | Research responsible ways to recognise threats earlier. |
| **Intelligence** | Understand where information came from, its quality and its context. |
| **Investigation** | Support lawful professional workflows under human control. |
| **Disruption** | Support authorised institutional efforts against criminal networks. |
| **Recovery** | Help survivors access referrals, continuing care and long-term protection. |

## Shared technology. Global potential.

### Multi-Agent Infrastructure

**Modular, bounded collaboration.** A trusted operator admits reviewed components through provider-neutral contracts. In a synthetic workflow, one component proposes a structured answer, another checks it, and Guardian rechecks evidence and authority before returning a result. Missing support or unresolved uncertainty can stop the answer. Developers can name their own providers and models. Genuine inference requires a separately authorised integration.

### Guardian Adaptive Learning (GALE)

**Reviewed institutional knowledge.** When a directory entry changes, feedback stays separate from trusted knowledge. A reviewer verifies the proposal, an editor evaluates it and a human approves the exact change. Teams can monitor, correct, withdraw and recover records. Institutions could use this pattern to maintain local guidance. GALE cannot retrain models or rewrite policy on its own.

### Guardian Horizon

**Research and responsible evolution.** Researchers can record an emerging threat or technology, assess the evidence and trace a gap to a proposed evaluation. Today this is a manual process using documentation templates. A shared record could help teams compare findings across regions while people retain control of any change.

### Security & Governance

**Human authority and accountability.** Independent policy denies execution by default. Institutions control permissions, records and recovery state. An approved local draft has a durable receipt so a retry does not silently repeat the change. Revocation and reconciliation protect later use. This can inform future institutional review processes. Process supervision limits trusted work and cannot safely isolate hostile code.

## How the foundation fits together

![Independent governance surrounds the adopter application, public interfaces, bounded analysis, reviewed learning and local custody. Operational integrations remain outside.](assets/architecture.svg)

The adopter calls Guardian through [public interfaces](docs/public-api.md). The institution controls knowledge and keeps current authority independently of the database. An analytical result cannot authorise an action. A consequential change requires a separate human decision. [Explore the architecture](docs/architecture.md).

## What developers can build

These are opportunities for adopters. Each application still needs local development, professional review and validation.

| Opportunity | Reuse from Guardian | Adopter work and validation |
|---|---|---|
| Safeguarding education | Reviewed records | Write lessons and check age suitability |
| Prevention and online safety research | Horizon register | Assess evidence and obtain ethics review |
| Verified resource navigation | Evidence-based lookup | Confirm local services, coverage and expiry |
| Victim assistance and referrals | Governed drafts | Design consent and rehearse safe handoffs |
| Self-harm prevention and support | Reviewed corrections | Verify support routes with clinicians |
| Safeguarding evaluation | Synthetic checks | Design cases and assess critical failures |
| Evidence quality | Source and revision references | Review credibility and context |
| Institutional knowledge | GALE review cycle | Define roles and test withdrawal |
| Professional workflows | Approval contracts | Validate procedures and due process |
| Authorised intelligence review | Scoped permissions | Establish lawful purpose and disclosure rules |
| Interagency readiness | Local receipts | Agree responsibilities and rehearse coordination |
| Survivor recovery | Knowledge monitoring | Co-design accessible, confidential support |
| Emerging threat research | Research templates | Evaluate confidence and document gaps |

## Why developers should contribute

A directory that says “unavailable” when a service cannot be verified can be more useful than a confident guess. A test for that behaviour can help every team that reuses the component.

Software developers, AI researchers and cybersecurity professionals can help. So can people who improve reliability, evaluation, accessibility, multilingual resources, documentation and safeguarding research. Start with [ten practical contributions](CONTRIBUTING.md).

## Why institutions should consider Guardian

A child protection organisation can keep its directory under local control. Researchers can compare fictional cases without sharing personal records. Authorised agencies can examine how a proposed change would be reviewed before trusting it.

Reusable components and provider choice can reduce dependence on central proprietary platforms. Each institution remains responsible for building, funding, securing, validating and operating its own application under lawful authority and professional oversight.

## Why open source?

A team with limited bandwidth or a small engineering budget should be able to learn from work done elsewhere. Shared tools and translated guidance can reduce duplication and widen participation in underserved regions. Real-world affordability and effectiveness remain unverified. Original contributions are available under [Apache License 2.0](LICENSE). The adapted regression scoring code retains its [MIT terms](THIRD_PARTY_NOTICES.md).

## Build Your First Guardian Application

Get the wheel, matching source distribution and SHA256SUMS from the v1.0.0 GitHub Release. Use the named distribution files, not the automatic repository snapshots.

1. Check the [supported environment](docs/compatibility.md) and [install offline](docs/installation.md).
2. Run the [fictional directory](docs/quickstart.md). Confirm that a missing entry stays unavailable.
3. [Build a custom component](docs/components.md) and have its implementation reviewed.
4. [Configure a bounded workflow](docs/workflows.md) and inspect its evidence.
5. Explore the [Community Library Resource Planner](docs/planner.md). It checks how many book displays can be assembled, then saves a human-approved draft exactly once.

### Developer documentation

| Journey | Guides |
|---|---|
| A · First run | [Installation](docs/installation.md) · [Quickstart](docs/quickstart.md) · [Troubleshooting](docs/troubleshooting.md) |
| B · Components | [Custom development](docs/components.md) · [Public API](docs/public-api.md) |
| C · Collaboration | [Multi-agent workflows](docs/workflows.md) · [Analytical validation](docs/extensions.md#analyse) |
| D · Providers | [Provider interfaces and usage limits](docs/providers.md) |
| E · Learning | [GALE](docs/adaptive-learning.md) |
| F · Local operations | [Approve and save a draft](docs/extensions.md#save-a-fictional-draft) |
| G · Independent application | [Reference application tutorial](docs/planner.md) |
| Design and research | [Architecture](docs/architecture.md) · [Guardian Horizon](docs/horizon/overview.md) |
| Verification | [Evaluation](docs/evaluation.md) · [Traceability](docs/traceability.md) · [Compatibility](docs/compatibility.md) |
| Responsible use | [Governance](docs/security-and-governance.md) · [Security](SECURITY.md) · [Safeguarding](SAFEGUARDING.md) |
| Participation | [Contribution guide](CONTRIBUTING.md) · [Release notes](RELEASE_NOTES.md) · [Changes](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) |

## Current capabilities and limits

| Evidence level | Scope |
|---|---|
| Internally verified | The v1.0.0 distribution contains **24 runtime modules** and **zero mandatory runtime dependencies**. The same Python files passed **94/94 installed checks** on the supported Linux profile before final documentation and licensing changes. The guides cover **seven developer journeys**. |
| Synthetic only | Reviewed components, provider identities, validated calculations, simulated human approvals, insert-only local drafts, duplicate prevention, revocation and recovery |
| Future integrations | Live local or hosted models, production credentials, institutional identity systems, operational data and external effects require additional authorised engineering. |
| Unverified | Independent third-party reproduction, production security and real-world safeguarding outcomes. Internal checks provide no independent certification. |

Read the [known limitations](docs/limitations.md) before adapting an example.

## Safeguarding and responsible use

Use fictional, non-graphic development data only. Never submit real child, victim or suspect records. Never collect, generate or distribute CSAM. Do not engage in unauthorised hacking, surveillance, criminal infiltration or vigilantism. No autonomous accusations, investigations or enforcement.

Keep observations, hypotheses and validated calculations separate from verified facts. Respect human authority, privacy, due process and applicable law. Guardian is not an emergency service. Direct real concerns to qualified local authorities.

## Build With Us

Protecting children is a shared responsibility.

Whether you are a developer, researcher, cybersecurity professional, safeguarding specialist or member of an authorised institution, your expertise can help advance technology that serves children and vulnerable communities.

Explore the [community opportunity roadmap](docs/roadmap.md) and [starter contributions](CONTRIBUTING.md). Choose an opportunity that fits your community and the evidence you can contribute.

**Together, we can build technology that makes the world safer for children.**
