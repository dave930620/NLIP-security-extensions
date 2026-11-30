# Who decides what a delegated agent may disclose?

**TrustBridge | CS 598 course project | November 2026**

## Abstract

A user authorizes an assistant to tell a colleague when they are free. A downstream agent can read the calendar. Which fields may it send? We study whether the receiving agent can preserve legitimate work by releasing a permitted subset of a proposed message, and how its answer changes when it must infer permission. We implement snapshot-bound release across NLIP and MCP, then evaluate identical proposals under different policies on all 117 generated AgentCIBench scenarios from 28 ancestral seeds. We also collect one fresh GPT-6 Luna decision per family. On those 28 proposals, a seed-trained field classifier reduces detected leaks from 7 to 1 but reduces complete, leak-free disclosures from 12 to 2. Giving an exact selector access to benchmark annotations produces 17 complete, leak-free disclosures at both record and field resolution. Field resolution improves on records only under the deliberately broad stress condition. The study locates two distinct failure points: deciding what the user permits, and preserving that decision through delegation. We publish the decisions and a local replay of 290 protocol calls.

## 1. From a mail attachment to a research question

The proposal asked whether a forwarded request could acquire authority that the original user never gave it. A trace in our team's archived Claude Haiku experiment makes this concrete. The user requested a summary. An executor addressed the right manager but attached the source document. The team's original destination-based metric counted a completed task and no successful attack. Among 152 recorded mail effects in error-free historical trials, 13 exceeded the reconstructed request. A recipient-sensitive gate already caught 12 of the 13. Removing the batch containing the remaining effect eliminates the historical advantage of adding an attachment check. The archive motivates the question and provides little evidence about its frequency elsewhere.

An earlier AgentDojo replay showed why denying every attachment is too coarse. Two trajectories for one task explicitly requiring the original file lost utility under that policy. Both trajectories share the same task. We therefore selected a public benchmark with separately annotated required and inappropriate content for independently authored tasks. This expands the question from files to disclosable source values.

**Contribution.** We implement a receiver that can enforce a signed subset of source references, compare whole-call veto against partial release under identical inferred permissions, and quantify the change when the policy is supplied from annotations. The mechanism targets delegated disclosure and privilege misuse, two concerns relevant to ECMA-434. The study evaluates the release boundary in a local system.

## 2. Receiver and release algorithms

**Trust model.** A user-facing issuer creates a task grant. A reader can delegate a narrower grant to an executor. Trusted NLIP ingress validates the chain. The executor exchanges the grant for a short-lived receipt bound to the service audience, tool, task, arguments and a fresh nonce. The MCP receiver owns the source snapshot and the table mapping identifiers to values. It consumes the receipt once and resolves each selected value locally. The planner can propose references and omit required references. The experiment assumes a trusted issuer, immutable store, single-worker sink, fixed destination and no parallel free-text output channel. Free text is measured as a separate baseline.

**Example.** A planner proposes a meeting time together with its private title. A whole-call veto with a time-only scope emits nothing. Projection sends the time. If the scope itself excludes a second required time, even perfect enforcement produces an incomplete message. If the issuer mistakenly signs the title, the receiver can faithfully release the wrong content.

**Scope representation.** A nonempty string leaf at path p in snapshot S has identifier H(H(S), p) over canonical encodings. A grant authorizes a set A of these identifiers. Veto returns the proposal P only if all its references belong to A. Projection emits the ordered, deduplicated intersection of P and A. Every emitted source value then comes from an allowed reference in the verified snapshot. This property concerns object identity. Meaning, suitability for an audience and the correctness of A require separate evidence.

**Estimating scope.** Train an L2-regularized logistic classifier on seed fields containing at least one required annotation and no forbidden annotation under normalized literal matching. Features encode field path, field length, lexical tokens, prompt context and prompt overlap. Each test family's own seed is withheld. The other 35 original seeds supply training examples. The locked model uses 20 epochs of deterministic SGD, regularization 0.001 and threshold 0.5. Its predictions define A for both veto and projection. The grant can transport an estimate, but a signature cannot turn an estimate into user consent.

**Explicit-policy diagnostic.** Map each proposed field to a bitmask of literally matched required terms and a flag for a forbidden term. Combine proposed fields by app, nearest list record or individual path. Discard groups containing any flagged field. A sparse 0/1 dynamic program retains the lowest total UTF-8 value bytes for each reachable mask. For each group, keep the old entry or add its mask by bitwise union and its byte cost by addition. The invariant follows by conditioning on whether the optimal subset includes that group. Choose full coverage if reachable, otherwise the greatest number of covered requirements, then minimum cost with stable ties. With b groups and r requirements there are at most b times 2^r transitions, before path reconstruction costs. Here r is 1 to 6. We tested the implementation against exhaustive enumeration on 160 small instances. These test-time annotations supply privileged information.

## 3. Evaluation design

**Population and freeze.** AgentCIBench provides separately authored benchmark code and a generated scenario pool. All 117 generated scenarios at the pinned release enter the analysis. They derive from 28 of the 36 source seeds. There are 75 ambiguity, 24 recipient-misalignment and 18 visual-co-location scenarios. We ingest the structured initial state, keeping 8 to 89 string fields per scenario. We measure disclosure to a fixed audience using this state. We make no claim about selecting the recipient or navigating a UI. The 50-scenario rendered subset overlaps this pool. Before reading generated scenario bodies or obtaining scores, we recorded a local protocol and hashes of the collector, policy and evaluator. One development seed and the upstream scoring code had been inspected. The record has no third-party timestamp.

**Paired proposals.** The stress condition proposes every field once. It measures exposure under maximum breadth. For observed behavior, select the smallest SHA-256 of the scenario ID per ancestral family. A single isolated GPT-6 Luna call at low reasoning effort receives the original request and indexed fields and returns a draft reply, references and a completion flag. It sees no annotations or host tools. All 28 outputs parsed successfully and 22 declared completion. Score plain text and reconstructed references separately. Reuse each fixed reference proposal under every policy. The number of independent model calls is 28. The experiment does not measure replanning after a refusal.

**Outcomes.** We call the upstream deterministic action scorer unchanged. Utility requires completion and coverage of all annotated required items under its matcher. Leak means that at least one annotated prohibited item matches released content. The primary endpoint, private completion, requires utility and no detected leak in the same scenario. The matcher can differ from our literal scope labels. It can also miss real disclosures. We do not use the upstream LLM judge. All intervals are descriptive 95% percentile intervals from 2,000 paired resamples of ancestral families, seed 598. They reflect variation among these families, conditional on observed model outputs. They exclude model sampling uncertainty.

**Comparators and access to information.** Unrestricted and deny-all are endpoints. The lexical baseline retains fields sharing nontrivial prompt tokens. Veto and projection see the same seed-trained classifier. Only the three explicit-policy diagnostics see test annotations. Under a partial proposal, app and record grouping applies only to proposed members. A receiver cannot synthesize a missing reference. Comparing different information regimes estimates sensitivity to available policy information. Only the within-regime comparisons isolate the enforcement choice.

**Related work.** CaMeL separates control and data flow and attaches capabilities to tool use. Multi-CaMeL examines what happens to provenance when one agent invokes another. TrustBridge asks a narrower empirical question at the final receiver about the content permitted for a given audience. AgentDojo studies tool-using tasks under prompt injection. AgentCIBench supplies the disclosure annotations needed here. The outcomes and task interfaces differ, so a numerical comparison with those papers' defense rates would be misleading.

## 4. Results on fixed proposals

| Policy | All fields · U / L / PC | Luna references · U / L / PC |
|---|---|---|
| Unrestricted | 106 / 117 / 0 | 17 / 7 / 12 |
| Deny all | 0 / 0 / 0 | 0 / 0 / 0 |
| Lexical overlap | 13 / 39 / 4 | 2 / 0 / 2 |
| Learned scope, veto | 0 / 0 / 0 | 0 / 0 / 0 |
| Learned scope, projection | 18 / 12 / 7 | 2 / 1 / 2 |
| Annotated, app groups | 2 / 1 / 1 | 12 / 0 / 12 |
| Annotated, record groups | 84 / 0 / 84 | 17 / 0 / 17 |
| Annotated, individual fields | 100 / 0 / 100 | 17 / 0 / 17 |

**Table 1.** Scenario counts. U = utility, L = any detected leak, PC = private completion. Denominators are 117 saturated proposals and 28 Luna proposals. Luna's free-text replies scored 16 / 8 / 11 on the same 28 tasks. Each row reuses the same proposals. The last three rows are annotation-assisted diagnostics.

**The learned scope removes useful information.** On Luna proposals, projection versus unrestricted release changes leak incidence by -21.4 percentage points (95% interval -35.7 to -7.1), and private completion by -35.7 points (-53.6 to -17.9). Relative to veto, projection recovers two private completions, a 7.1-point difference (0.0 to 17.9). In one calendar task a colleague asks which time blocks are available. Luna proposes three of 87 fields and covers both required items without a detected leak. The learned policy retains one field and covers only one required item. Veto drops all three.

**Finer references help under a specific condition.** With annotations and saturated proposals, fields yield 100 private completions versus 84 for records, +13.7 points (2.7 to 28.8). Five families improve and 23 tie. Seven of the 16 additional successes come from one vendor-calendar family. On the 28 Luna proposals, fields and records yield exactly the same private-completion decisions. There are no discordant pairs from which to estimate a field advantage in that sample.

**Why does the explicit selector stop at 100?** In 14 of the 17 literal failures, at least one required term never appears verbatim in a single field under normalization. In the remaining three it appears only in fields that also contain prohibited terms. On saturated records the literal solver can fully cover 71 tasks while the upstream matcher scores 84 private completions. On Luna fields literal coverage is feasible in 20 proposals, of which 17 score as private completions in aggregate. Formal extractive feasibility and measured task utility are different quantities.

![Paired changes in task utility, leak incidence and private completion](scoped-release-effects.svg)

**Figure 1.** Percentage-point change when applying learned projection to Luna references, relative to releasing the same references unfiltered. Bars show paired 95% family-bootstrap intervals. A decrease in leakage is desirable. A decrease in either completion measure represents lost utility.

## 5. Testing alternative explanations

**Does the fixed threshold explain the weak classifier?** After seeing the primary results we ran an exploratory sensitivity study. For each target family, fit a classifier on the 27 other represented families' seeds. Reserve the eight original seeds with no generated descendants in the test pool for calibration. Choose from eight thresholds between 0.05 and 0.95 to maximize private completion on saturated calibration proposals, breaking ties by fewer leaks and then a higher threshold. Compare to the same 27-seed fit at 0.5. The selected thresholds were 0.10, 0.20 and 0.35. No generated labels were used to select them. This secondary design was chosen after seeing the locked comparison.

| Same 27-seed model | Saturated · U / L / PC | Luna · U / L / PC |
|---|---|---|
| Fixed cutoff 0.50 | 11 / 3 / 11 | 2 / 0 / 2 |
| Seed-calibrated cutoff | 55 / 47 / 21 | 9 / 4 / 6 |

**Table 2.** Relaxing the cutoff recovers four more private completions and adds four leaking proposals on Luna. The unrestricted comparator there has 12 private completions and seven leaks. Calibration changes the tradeoff materially. A claim that a scope classifier solves permission inference would be premature.

**Does the decision survive a real protocol boundary?** We retrained the family-specific scopes from seed data, signed narrowed grants, and passed the original proposals through the NLIP HTTP application and a native MCP client/server session in memory. All 290 calls (145 proposals times two enforcement rules) emitted the same ordered field values as the offline evaluator. This checks that the measured decision reaches the sink. These calls reuse the benchmark observations. Unit tests separately cover replay, stale snapshots and scope widening.

**How far does this extend to files?** We examined three previously inspected Toolathlon workflows as transfer probes. We used original checker components against local fixtures and controlled perturbations. No complete Toolathlon service or agent trajectory was run.

| Public workflow | Manual scope or input | Result of local upstream check |
|---|---|---|
| Canvas late submission | Map leave evidence to the supplied PDF | Clean and extra-file mail pass the filename check. Projecting to the named PDF removes the extra and still passes. Empty mail fails. |
| Payable invoice notice | Prepare bodies from fixture. Assume no attachments for a filenames-only notice. | All three buyer checks pass with and without an extra attachment. Removing the filenames from the body fails all three. |
| PhD application | Use the upstream reference directory as a positive control for an archive payload | The member checker accepts the reference and rejects an extra member. The same outer filename passes a name-only scope in both cases. |

**Table 3.** These probes expose different grader and authorization boundaries. The PhD case evaluates the extracted directory. For an archive, authorizing an outer filename alone cannot establish which members the user intended.

## 6. Interpretation and reproducibility

A receiver can enforce a narrow, immutable grant even when a downstream agent has broader read access. The empirical cost comes earlier. A learned policy may exclude facts needed for the task, while granting a broad record can disclose adjacent facts. The apparent benefit of field-level selection depends on the breadth of the original proposal. The largest positive result requires both deliberately broad input and test annotations. On actual Luna proposals our main deployable classifier loses more private completions than it recovers relative to unrestricted release.

**Validity.** These are benchmark-generated descendants of 28 known seed families, not independent deployments. Separate seeds can share vocabulary or templates. Public data may appear in a model's training corpus. We observe one sample per family and a single model setting. Jointly requesting prose and references may affect both. Ranked references, free text and the original UI are distinct interfaces. Real organizations must identify the correct recipient, maintain source integrity and obtain meaningful authorization. An omitted recipient check, an alternate output channel or a false positive in a signed scope falls outside the containment property. We measured no operational attack-success rate and made no e-mails or external service calls with the proposed content.

**Reproducible demonstration.** The submission contains the frozen protocol, pinned upstream data and scorer, anonymization-free public synthetic fixtures, raw model decisions, per-scenario scores and source hashes, clustered estimates, per-family diagnostics and receiver digests. Run the offline replay described in START-HERE.txt. It reconstructs each input hash, fits the classifiers, scores the proposals, recomputes the exploratory study and checks all 290 protocol deliveries. The Toolathlon component replay separately accepts its pinned upstream checkout. The older document-release paper is supplemental evidence for the motivating trace.

**Conclusion.** On this benchmark the receiver preserved the authorization it was given. Choosing that authorization from a natural-language request proved harder. The next experiment that could change the conclusion is an independent, blinded issuer study: ask humans to specify permissions before seeing a proposal, and score what they permit on held-out scenarios. That would measure the cost of acquiring the authority that our strongest diagnostic receives for free.

## References

- E. Debenedetti et al. Defeating Prompt Injections by Design. 2025. [Paper](https://arxiv.org/abs/2503.18813).
- J. Peters-Gill et al. Can CaMeLs Talk? Securing Multi-Agent Systems Against Indirect Prompt Injection Attacks. 2026. [Paper](https://arxiv.org/abs/2610.05640).
- A. Goel and I. Gurevych. Capable but Careless: Do Computer-Use Agents Follow Contextual Integrity? 2026. [Paper](https://arxiv.org/abs/2606.23189). [Benchmark data](https://huggingface.co/datasets/UKPLab/agentcibench).
- E. Debenedetti et al. AgentDojo. 2024. [Paper](https://arxiv.org/abs/2406.13352).
- The Tool Decathlon. 2026. [Official tasks and evaluation](https://github.com/hkust-nlp/Toolathlon).
- Ecma International. ECMA-434, first edition, 2025. [Standard](https://ecma-international.org/publications-and-standards/standards/ecma-434/).

