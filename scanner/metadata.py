"""
Metadata retrieval for PHI Scanner.

Supports both local force-app structure and live API retrieval.
"""

import os
import glob
import xml.etree.ElementTree as ET
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any

from .connection import SalesforceConnection


@dataclass
class FieldInfo:
    """Information about a Salesforce field."""
    api_name: str
    label: str
    field_type: str
    object_name: str
    length: Optional[int] = None
    precision: Optional[int] = None
    is_custom: bool = False
    is_encrypted: bool = False
    is_queryable: bool = True
    description: Optional[str] = None


@dataclass
class ObjectInfo:
    """Information about a Salesforce object."""
    api_name: str
    label: str
    is_custom: bool = False
    is_queryable: bool = True
    fields: List[FieldInfo] = field(default_factory=list)


class MetadataScanner:
    """Scans metadata from local files or Salesforce API."""

    # Standard objects commonly containing data
    STANDARD_OBJECTS = [
        'Account', 'Contact', 'Lead', 'Opportunity', 'Case',
        'Task', 'Event', 'Campaign', 'User', 'Contract',
        'Order', 'Product2', 'Pricebook2', 'Asset'
    ]

    # System fields to skip
    SYSTEM_FIELDS = {
        'Id', 'IsDeleted', 'CreatedDate', 'CreatedById',
        'LastModifiedDate', 'LastModifiedById', 'SystemModstamp',
        'LastActivityDate', 'LastViewedDate', 'LastReferencedDate',
        'MasterRecordId', 'RecordTypeId', 'OwnerId'
    }

    def __init__(
        self,
        connection: Optional[SalesforceConnection] = None,
        source_path: Optional[str] = None
    ):
        """
        Initialize metadata scanner.

        Args:
            connection: Salesforce connection for API access
            source_path: Path to force-app directory for local scanning
        """
        self.connection = connection
        self.source_path = source_path

    def get_objects_local(self, object_filter: List[str] = None) -> List[ObjectInfo]:
        """
        Get objects from local force-app structure.

        Args:
            object_filter: List of object names to include (None = all)

        Returns:
            List of ObjectInfo with fields populated
        """
        if not self.source_path:
            raise ValueError("source_path required for local scanning")

        objects_path = Path(self.source_path) / "main" / "default" / "objects"

        if not objects_path.exists():
            # Try alternate path
            objects_path = Path(self.source_path) / "objects"
            if not objects_path.exists():
                raise FileNotFoundError(f"Objects directory not found: {objects_path}")

        objects = []

        for obj_dir in objects_path.iterdir():
            if not obj_dir.is_dir():
                continue

            obj_name = obj_dir.name

            # Apply filter
            if object_filter and obj_name not in object_filter:
                continue

            # Get fields
            fields = self._get_fields_local(obj_dir, obj_name)

            obj_info = ObjectInfo(
                api_name=obj_name,
                label=obj_name.replace('__c', '').replace('_', ' '),
                is_custom=obj_name.endswith('__c'),
                fields=fields
            )
            objects.append(obj_info)

        return sorted(objects, key=lambda x: x.api_name)

    def _get_fields_local(self, obj_dir: Path, object_name: str) -> List[FieldInfo]:
        """Get fields from local field-meta.xml files."""
        fields_path = obj_dir / "fields"
        fields = []

        if not fields_path.exists():
            return fields

        for field_file in fields_path.glob("*.field-meta.xml"):
            field_name = field_file.stem.replace('.field-meta', '')

            # Skip system fields
            if field_name in self.SYSTEM_FIELDS:
                continue

            # Parse XML for field details
            field_info = self._parse_field_xml(field_file, object_name)
            if field_info:
                fields.append(field_info)

        return sorted(fields, key=lambda x: x.api_name)

    def _parse_field_xml(self, xml_path: Path, object_name: str) -> Optional[FieldInfo]:
        """Parse a field-meta.xml file."""
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()

            # Handle namespace
            ns = {'sf': 'http://soap.sforce.com/2006/04/metadata'}

            # Try with and without namespace
            def get_text(tag):
                elem = root.find(f'sf:{tag}', ns)
                if elem is None:
                    elem = root.find(tag)
                return elem.text if elem is not None else None

            field_name = xml_path.stem.replace('.field-meta', '')

            return FieldInfo(
                api_name=field_name,
                label=get_text('label') or field_name.replace('__c', '').replace('_', ' '),
                field_type=get_text('type') or 'Unknown',
                object_name=object_name,
                length=int(get_text('length')) if get_text('length') else None,
                is_custom=field_name.endswith('__c'),
                is_encrypted=get_text('type') == 'EncryptedText',
                description=get_text('description')
            )

        except ET.ParseError:
            return FieldInfo(
                api_name=xml_path.stem.replace('.field-meta', ''),
                label=xml_path.stem.replace('.field-meta', '').replace('__c', '').replace('_', ' '),
                field_type='Unknown',
                object_name=object_name,
                is_custom=True
            )

    def get_objects_api(
        self,
        object_filter: List[str] = None,
        exclude_objects: List[str] = None,
        include_standard: bool = True
    ) -> List[ObjectInfo]:
        """
        Get objects from Salesforce API.

        Args:
            object_filter: List of object names to include (None = auto-select)
            exclude_objects: List of object names to exclude
            include_standard: Include standard objects in auto-selection

        Returns:
            List of ObjectInfo with fields populated
        """
        if not self.connection:
            raise ValueError("connection required for API scanning")

        exclude_objects = exclude_objects or []

        # Get all objects from org
        sobjects_result = self.connection.get_objects()
        if "error" in sobjects_result:
            raise ConnectionError(f"Failed to get objects: {sobjects_result.get('error')}")

        all_objects = sobjects_result.get("sobjects", [])

        # Filter objects
        objects_to_scan = []
        for obj in all_objects:
            name = obj.get("name", "")

            # Skip excluded
            if name in exclude_objects:
                continue

            # Skip non-queryable
            if not obj.get("queryable", False):
                continue

            # Apply filter
            if object_filter:
                if name in object_filter:
                    objects_to_scan.append(name)
            else:
                # Auto-select: custom objects + standard objects
                if name.endswith('__c'):
                    objects_to_scan.append(name)
                elif include_standard and name in self.STANDARD_OBJECTS:
                    objects_to_scan.append(name)

        # Get field details for each object
        objects = []
        for obj_name in objects_to_scan:
            obj_info = self._describe_object_api(obj_name)
            if obj_info:
                objects.append(obj_info)

        return sorted(objects, key=lambda x: x.api_name)

    def _describe_object_api(self, object_name: str) -> Optional[ObjectInfo]:
        """Get object details from describe API."""
        result = self.connection.describe_object(object_name)

        if "error" in result:
            return None

        fields = []
        for f in result.get("fields", []):
            # Skip system fields
            if f.get("name") in self.SYSTEM_FIELDS:
                continue

            # Skip non-queryable fields
            if not f.get("filterable", True):
                continue

            fields.append(FieldInfo(
                api_name=f.get("name", ""),
                label=f.get("label", ""),
                field_type=f.get("type", "Unknown"),
                object_name=object_name,
                length=f.get("length"),
                precision=f.get("precision"),
                is_custom=f.get("custom", False),
                is_encrypted=f.get("encrypted", False),
                is_queryable=f.get("filterable", True),
            ))

        return ObjectInfo(
            api_name=object_name,
            label=result.get("label", object_name),
            is_custom=result.get("custom", False),
            is_queryable=result.get("queryable", True),
            fields=sorted(fields, key=lambda x: x.api_name)
        )

    def get_objects(
        self,
        mode: str = "api",
        object_filter: List[str] = None,
        exclude_objects: List[str] = None
    ) -> List[ObjectInfo]:
        """
        Get objects based on scan mode.

        Args:
            mode: "local", "api", or "hybrid"
            object_filter: List of object names to include
            exclude_objects: List of object names to exclude

        Returns:
            List of ObjectInfo
        """
        exclude_objects = exclude_objects or []

        if mode == "metadata-only":
            objects = self.get_objects_local(object_filter)
        elif mode == "full":
            objects = self.get_objects_api(object_filter, exclude_objects)
        elif mode == "hybrid":
            # Get objects from local, but use API for field details
            local_objects = self.get_objects_local(object_filter)
            local_names = [o.api_name for o in local_objects]
            objects = self.get_objects_api(local_names, exclude_objects)
        else:
            raise ValueError(f"Invalid mode: {mode}")

        # Apply exclusions
        return [o for o in objects if o.api_name not in exclude_objects]

    def get_field_count(self, objects: List[ObjectInfo]) -> Dict[str, int]:
        """Get field counts by object."""
        return {obj.api_name: len(obj.fields) for obj in objects}

    def get_total_fields(self, objects: List[ObjectInfo]) -> int:
        """Get total field count across all objects."""
        return sum(len(obj.fields) for obj in objects)
