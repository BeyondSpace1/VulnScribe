# Detection benchmark v1

Run `python -m scripts.detection_benchmark` from a trusted checkout in the
development environment. The JSON report includes aggregate and per-rule
metrics plus case IDs for errors. The script passes inert examples to ScanService
and never executes snippets or sends HTTP requests.

## Label policy

Each row in `tests/fixtures/detection_v1.json` contains the language, rule ID,
two examples expected to raise that rule and two controls expected to raise
no rule. Cases are numbered 1 through 4 in that order. Candidate behavior
includes literal HTML assignments and credential-shaped comments. Equality
comparisons and descriptions of operations in comments or strings are controls.
Multiline operations count. JavaScript and TypeScript share two rules.

The 52 code cases are supplemented by 12 saved-response cases. For each
scheme, five omit one header apiece and one has all headers. HSTS applies
only to HTTPS. These cases measure header presence alone.

## Reading the results

Count each case and rule pair once. A wrong rule yields both a miss and an
extra prediction. Micro precision is TP / (TP + FP) and micro recall is
TP / (TP + FN), summed across pairs before division. Undefined ratios are null.

With scanner revision 01d72d2, the 64 examples produced 33 true positives,
6 false positives and 2 false negatives. Four extra PHP alerts involved
comments or quoted text. Go flagged a comment and JavaScript flagged equality.
Go and JavaScript each missed one multiline example.

After context and multiline handling changes, all 35 expected rule matches
were observed without any additional alerts. The suite requires zero v1
mismatches. These cases guided the fixes, so this is a regression result. Keep v1 labels stable for comparisons.
These examples are separate from regression fixtures but internally authored,
small and selected for edge cases. No external review or real-world accuracy
estimate is implied. A candidate is never proof of exploitability.
