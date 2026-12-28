import sys

STOPPED = 130
"""What a shell expects from a program that ended with Ctrl-C."""

try:
    from cfn_review.cli import EXIT_ERROR, main

    code = main()
except KeyboardInterrupt:
    code = STOPPED
except Exception as error:
    import traceback

    # Without the message of the error, which may contain a value from the template.
    steps = traceback.extract_tb(error.__traceback__)[-3:]
    way = " > ".join(f"{step.filename.rpartition('/')[2]}:{step.lineno}" for step in steps)
    print(
        f"error: cfn-review itself failed ({type(error).__name__} at {way}). That is a mistake "
        "in the tool, not in your template. Please report this line",
        file=sys.stderr,
    )
    code = EXIT_ERROR
sys.exit(code)
