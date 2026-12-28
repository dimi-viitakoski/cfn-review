"""How long do reviews take, and how much memory? The same input every time.

    docker compose run --rm -T --entrypoint python test tools/bench.py

For development only. Compare with the numbers in docs/how-it-works.md after a larger change.
"""

import contextlib
import io
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PART = """\
  Role{n}:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement: [{{Effect: Allow, Principal: {{Service: lambda.amazonaws.com}}, Action: "sts:AssumeRole"}}]
      Policies:
        - PolicyName: own
          PolicyDocument:
            Statement: [{{Effect: Allow, Action: ["sqs:ReceiveMessage", "sqs:Delete*"], Resource: !GetAtt Queue{n}.Arn}}]
  Queue{n}: {{Type: AWS::SQS::Queue}}
  Function{n}:
    Type: AWS::Lambda::Function
    Properties: {{Runtime: python3.12, Handler: app.main, Role: !GetAtt Role{n}.Arn, Code: {{ZipFile: "import boto3"}}}}
  Mapping{n}:
    Type: AWS::Lambda::EventSourceMapping
    Properties: {{EventSourceArn: !GetAtt Queue{n}.Arn, FunctionName: !Ref Function{n}}}
  Alarm{n}:
    Type: AWS::CloudWatch::Alarm
    Properties: {{Dimensions: [{{Name: FunctionName, Value: !Ref Function{n}}}]}}
"""  # noqa: E501
SIZES = {"5 resources": (1, 1), "500 resources": (1, 100), "90 stacks, 9000 resources": (90, 20)}


def one(folder: str) -> None:
    from cfn_review.cli import main

    start = time.perf_counter()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        main([folder, "--format", "html"])
    memory = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
    print(f"{time.perf_counter() - start:.2f} s, {memory} MB")


def all_sizes() -> None:
    for name, (stacks, parts) in SIZES.items():
        with tempfile.TemporaryDirectory() as folder:
            text = "Resources:\n" + "".join(PART.format(n=n) for n in range(parts))
            for number in range(stacks):
                (Path(folder) / f"stack{number}.yaml").write_text(text)
            command = [sys.executable, __file__, folder]
            runs = [subprocess.run(command, capture_output=True, text=True) for _ in range(3)]
            print(f"{name}: {min(run.stdout.strip() for run in runs)}")


if __name__ == "__main__":
    one(sys.argv[1]) if len(sys.argv) > 1 else all_sizes()
