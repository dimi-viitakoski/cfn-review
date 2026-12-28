"""Files in S3 that a Glue table describes. Shared by the rules about data lakes."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from cfn_review.model import Architecture, Map, Resource, Unknown, target_of, to_text


@dataclass(frozen=True)
class Table:
    resource: Resource
    bucket: str
    folder: str
    """Such as `raw/`."""


def tables(architecture: Architecture) -> Iterator[Table]:
    """The Glue tables whose files are in a bucket of this template."""
    for table in architecture.of_type("AWS::Glue::Table"):
        place = place_of(table.get("TableInput", "StorageDescriptor", "Location"))
        if place is not None and place[0] in architecture.resources:
            yield Table(table, *place)


def place_of(address: Any) -> tuple[str, str] | None:
    """The bucket and the folder in `s3://${Bucket}/folder/`, when nothing else is unknown."""
    if not isinstance(address, Unknown) or len(address.links) != 1 or not address.links[0]:
        return None
    before, after = address.pieces
    if before not in ("s3://", "s3a://") or (after and not after.startswith("/")):
        return None
    return address.links[0], after[1:]


def setting(table: Table, name: str) -> Any:
    """One of the free settings of a table, whose names contain dots."""
    settings = table.resource.get("TableInput", "Parameters")
    return settings.get(name) if isinstance(settings, Map) else None


def deliveries(architecture: Architecture) -> Iterator[tuple[Resource, str, str, str | None]]:
    """The Firehose streams to S3: where the settings are, the bucket, and the folder if known."""
    for stream in architecture.of_type("AWS::KinesisFirehose::DeliveryStream"):
        for name in ("ExtendedS3DestinationConfiguration", "S3DestinationConfiguration"):
            bucket = target_of(stream.get(name, "BucketARN"))
            if bucket is not None:
                yield stream, name, bucket, to_text(stream.get(name, "Prefix"))
