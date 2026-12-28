"""SEC-005: an internet-facing Application Load Balancer that answers over plain HTTP.

Network Load Balancers are left out: a TCP listener may pass encrypted traffic through.
"""

from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from cfn_review.model import (
    ABSENT,
    Answer,
    Architecture,
    CouldNotCheck,
    Evidence,
    Map,
    Pillar,
    Problem,
    Resource,
    Rule,
    Seq,
    Severity,
    Unknown,
    all_of,
    any_of,
    target_of,
    to_text,
)

BALANCER = "AWS::ElasticLoadBalancingV2::LoadBalancer"


def check(architecture: Architecture) -> Iterator[Problem | CouldNotCheck]:
    balancers = {balancer.logical_id: balancer for balancer in architecture.of_type(BALANCER)}
    extra, loose = _extra_rules(architecture)
    for listener in architecture.of_type("AWS::ElasticLoadBalancingV2::Listener"):
        balancer = balancers.get(target_of(listener.get("LoadBalancerArn")) or "")
        places = [(listener, "DefaultActions", _answers_plainly(listener.get("DefaultActions")))]
        for rule in extra[listener.logical_id]:
            answer = all_of([rule.exists, _answers_plainly(rule.get("Actions"))])
            places.append((rule, "Actions", answer))
        answer = all_of(
            [
                _is(listener.get("Protocol"), "HTTP"),
                _is_public(balancer),
                any_of([*(place[2] for place in places), loose]),
            ]
        )
        if isinstance(answer, Unknown):
            yield CouldNotCheck(listener, (), answer)
        elif answer and balancer:
            resource, name, _ = next(place for place in places if place[2] is True)
            yield Problem(
                listener,
                (),
                (
                    Evidence(f"{balancer.logical_id} is open to the internet", balancer.line),
                    Evidence(
                        f"{listener.logical_id} accepts plain HTTP", listener.line_of("Protocol")
                    ),
                    Evidence(
                        f"{resource.logical_id} answers without switching to HTTPS",
                        resource.line_of(name),
                    ),
                ),
            )


def _extra_rules(architecture: Architecture) -> tuple[dict[str, list[Resource]], Answer]:
    """The rules of each listener, and whether one of an unknown listener answers plainly."""
    extra: dict[str, list[Resource]] = defaultdict(list)
    loose: list[Answer] = []
    for rule in architecture.of_type("AWS::ElasticLoadBalancingV2::ListenerRule"):
        listener = rule.get("ListenerArn")
        if isinstance(listener, Unknown):
            loose.append(all_of([listener, rule.exists, _answers_plainly(rule.get("Actions"))]))
        else:
            extra[target_of(listener) or ""].append(rule)
    return extra, any_of(loose)


def _is(value: Any, wanted: str) -> Answer:
    return value if isinstance(value, Unknown) else to_text(value) == wanted


def _is_public(balancer: Resource | None) -> Answer:
    if balancer is None:
        return Unknown("its load balancer is not in the template")
    kind, scheme = balancer.get("Type"), balancer.get("Scheme")
    return all_of(
        [
            kind is ABSENT or _is(kind, "application"),  # the default
            scheme is ABSENT or _is(scheme, "internet-facing"),  # the default
        ]
    )


def _answers_plainly(actions: Any) -> Answer:
    """Whether it sends visitors on over HTTP. A fixed answer, such as "403", gives nothing away."""
    if isinstance(actions, Unknown):
        return actions
    return any_of(_action(item) for item in actions) if isinstance(actions, Seq) else False


def _action(action: Any) -> Answer:
    if isinstance(action, Unknown):
        return action
    if not isinstance(action, Map):
        return False
    kind = action.get("Type", ABSENT)
    if isinstance(kind, Unknown):
        return kind
    if to_text(kind) != "redirect":
        return to_text(kind) == "forward"
    config = action.get("RedirectConfig", ABSENT)
    if isinstance(config, Unknown):
        return config
    protocol = config.get("Protocol", ABSENT) if isinstance(config, Map) else ABSENT
    return protocol if isinstance(protocol, Unknown) else to_text(protocol) != "HTTPS"


RULE = Rule(
    id="SEC-005",
    title="Internet-facing load balancer without HTTPS",
    pillar=Pillar.SECURITY,
    severity=Severity.HIGH,
    why="Plain HTTP isn't encrypted. Anyone on the way between a visitor and the load balancer "
    "can read passwords and session cookies, or change the page.",
    fix="Add an HTTPS listener with a certificate, and let the HTTP listener only redirect to it. "
    "Public certificates from AWS Certificate Manager are free, but need a domain name you "
    "control. The security group must also allow port 443. Clients that can't follow a redirect "
    "stop working.",
    example="""
DefaultActions:
  - Type: redirect
    RedirectConfig:
      Protocol: HTTPS
      Port: "443"
      StatusCode: HTTP_301
""",
    docs="https://docs.aws.amazon.com/securityhub/latest/userguide/elb-controls.html#elb-1",
    check=check,
)
