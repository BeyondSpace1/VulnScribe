"""Synthetic source strings exercise newer grammar without executing them."""

import sys

import pytest

from vulnscribe.models import InputType, ScanTarget
from vulnscribe.scanners.static_code import StaticCodeScanner


@pytest.mark.parametrize("minimum,source", [
    ((3, 12), 'type Alias = str\neval("synthetic")\n'),
    ((3, 14), 'template = t"{eval(synthetic_expression)}"\n'),
])
def test_eval_candidate_in_version_specific_grammar(minimum, source):
    if sys.version_info[:2] < minimum:
        pytest.skip("Grammar newer than this compatibility interpreter")
    target = ScanTarget(input_type=InputType.SOURCE_CODE, language="python",
                        filename="synthetic.py", source=source)
    findings = StaticCodeScanner().scan(target)
    assert any(finding.rule_id == "VS-PY-001" for finding in findings)
