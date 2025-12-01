"""
Interactive CLI for PHI Scanner.

Provides interactive object selection with categorization.
"""

import sys
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass

from .connection import SalesforceConnection


@dataclass
class ObjectChoice:
    """Represents an object available for selection."""
    api_name: str
    label: str
    is_custom: bool
    record_count: Optional[int] = None
    selected: bool = False


def get_available_objects(connection: SalesforceConnection) -> List[ObjectChoice]:
    """
    Get list of queryable objects from the org.

    Returns objects sorted by custom first, then alphabetically.
    """
    result = connection.get_objects()

    if "error" in result:
        raise ConnectionError(f"Failed to get objects: {result.get('error')}")

    objects = []
    for obj in result.get("sobjects", []):
        # Skip non-queryable and system objects
        if not obj.get("queryable", False):
            continue

        name = obj.get("name", "")

        # Skip common system/internal objects
        skip_prefixes = [
            "Apex", "Auth", "Background", "Batch", "Bulk", "Content",
            "Cron", "Custom", "Dashboard", "Data", "Document", "Duplicate",
            "Email", "Entity", "Event", "Feed", "Field", "File", "Flow",
            "Folder", "Group", "Holiday", "Icon", "Idea", "Knowledge",
            "Layout", "Lightning", "List", "Login", "Macro", "Mail",
            "Matching", "Metadata", "Name", "Note", "OAuth", "Object",
            "Org", "Owner", "Package", "Partner", "Period", "Perm",
            "Platform", "Process", "Profile", "Publisher", "Push", "Queue",
            "Quick", "Recent", "Record", "Redirect", "Report", "Saml",
            "Sandbox", "Scontrol", "Search", "Security", "Service", "Session",
            "Setup", "Share", "Site", "Skill", "Sobject", "Solution",
            "Stamp", "Static", "Stream", "Tab", "Tag", "Task", "Tenant",
            "Territory", "Theme", "Timer", "Topic", "Translation", "Trigger",
            "TwoFactor", "Ui", "Undo", "User", "Verification", "View",
            "Visual", "Vote", "Wave", "Web", "Work"
        ]

        # Keep standard objects we care about
        keep_standard = [
            "Account", "Contact", "Lead", "Opportunity", "Case",
            "Campaign", "Contract", "Order", "Product2", "Asset",
            "Task", "Event"
        ]

        is_custom = name.endswith("__c")

        # Include custom objects and specific standard objects
        if is_custom:
            objects.append(ObjectChoice(
                api_name=name,
                label=obj.get("label", name),
                is_custom=True
            ))
        elif name in keep_standard:
            objects.append(ObjectChoice(
                api_name=name,
                label=obj.get("label", name),
                is_custom=False
            ))

    # Sort: custom objects first, then standard, alphabetically within each group
    objects.sort(key=lambda x: (not x.is_custom, x.api_name))

    return objects


def display_objects_menu(
    objects: List[ObjectChoice],
    page_size: int = 20
) -> None:
    """Display objects in a paginated menu format."""
    custom_objects = [o for o in objects if o.is_custom]
    standard_objects = [o for o in objects if not o.is_custom]

    print("\n" + "=" * 60)
    print("AVAILABLE OBJECTS FOR PHI SCAN")
    print("=" * 60)

    print(f"\n{'CUSTOM OBJECTS':^60}")
    print("-" * 60)

    for i, obj in enumerate(custom_objects, 1):
        selected = "[X]" if obj.selected else "[ ]"
        print(f"  {i:3}. {selected} {obj.api_name:<40} ({obj.label})")

    if standard_objects:
        print(f"\n{'STANDARD OBJECTS':^60}")
        print("-" * 60)

        start_idx = len(custom_objects) + 1
        for i, obj in enumerate(standard_objects, start_idx):
            selected = "[X]" if obj.selected else "[ ]"
            print(f"  {i:3}. {selected} {obj.api_name:<40} ({obj.label})")

    print("-" * 60)
    selected_count = sum(1 for o in objects if o.selected)
    print(f"  Selected: {selected_count} objects")
    print()


def parse_selection_input(input_str: str, max_index: int) -> Tuple[str, List[int]]:
    """
    Parse user selection input.

    Supports:
    - Single numbers: "5"
    - Ranges: "1-10"
    - Comma-separated: "1,3,5,7"
    - Mixed: "1-5,8,10-12"
    - "all" to select all
    - "none" to clear selection
    - "custom" to select all custom objects
    - "standard" to select all standard objects
    - "done" to finish selection

    Returns (command, list of indices)
    """
    input_str = input_str.strip().lower()

    # Special commands
    if input_str in ["done", "d", "go", "g", "run", "r"]:
        return ("done", [])
    if input_str in ["all", "a"]:
        return ("all", [])
    if input_str in ["none", "n", "clear", "c"]:
        return ("none", [])
    if input_str in ["custom", "cu"]:
        return ("custom", [])
    if input_str in ["standard", "std", "s"]:
        return ("standard", [])
    if input_str in ["quit", "q", "exit"]:
        return ("quit", [])
    if input_str in ["help", "h", "?"]:
        return ("help", [])

    # Parse number selections
    indices = []
    parts = input_str.replace(" ", "").split(",")

    for part in parts:
        if not part:
            continue

        if "-" in part:
            # Range: "1-10"
            try:
                start, end = part.split("-", 1)
                start_idx = int(start)
                end_idx = int(end)
                if 1 <= start_idx <= max_index and 1 <= end_idx <= max_index:
                    indices.extend(range(start_idx, end_idx + 1))
            except ValueError:
                pass
        else:
            # Single number
            try:
                idx = int(part)
                if 1 <= idx <= max_index:
                    indices.append(idx)
            except ValueError:
                pass

    return ("select", list(set(indices)))


def show_help():
    """Display help for interactive selection."""
    print("""
SELECTION COMMANDS:
  Numbers     - Select/toggle specific objects (e.g., "1,3,5" or "1-10")
  all / a     - Select all objects
  none / n    - Clear all selections
  custom / cu - Select all custom objects
  std / s     - Select all standard objects
  done / d    - Finish selection and start scan
  quit / q    - Exit without scanning
  help / h    - Show this help

EXAMPLES:
  1-5,8,10    - Select objects 1 through 5, plus 8 and 10
  custom      - Select all custom objects only
  all         - Select everything
  done        - Proceed with current selection
""")


def interactive_object_selection(
    connection: SalesforceConnection,
    preselect_custom: bool = True
) -> List[str]:
    """
    Interactive CLI for selecting objects to scan.

    Args:
        connection: Active Salesforce connection
        preselect_custom: If True, pre-select all custom objects

    Returns:
        List of selected object API names
    """
    print("\nFetching available objects from org...")
    objects = get_available_objects(connection)

    if not objects:
        print("No queryable objects found in org.")
        return []

    print(f"Found {len(objects)} objects ({sum(1 for o in objects if o.is_custom)} custom, {sum(1 for o in objects if not o.is_custom)} standard)")

    # Pre-select custom objects if requested
    if preselect_custom:
        for obj in objects:
            if obj.is_custom:
                obj.selected = True

    while True:
        display_objects_menu(objects)

        print("Enter selection (numbers, ranges, or command). Type 'help' for options.")
        try:
            user_input = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSelection cancelled.")
            return []

        if not user_input:
            continue

        command, indices = parse_selection_input(user_input, len(objects))

        if command == "done":
            selected = [o.api_name for o in objects if o.selected]
            if not selected:
                print("No objects selected. Select at least one object or type 'quit' to exit.")
                continue
            return selected

        elif command == "quit":
            print("Scan cancelled.")
            return []

        elif command == "help":
            show_help()

        elif command == "all":
            for obj in objects:
                obj.selected = True
            print(f"Selected all {len(objects)} objects.")

        elif command == "none":
            for obj in objects:
                obj.selected = False
            print("Cleared all selections.")

        elif command == "custom":
            for obj in objects:
                obj.selected = obj.is_custom
            custom_count = sum(1 for o in objects if o.is_custom)
            print(f"Selected {custom_count} custom objects.")

        elif command == "standard":
            for obj in objects:
                obj.selected = not obj.is_custom
            std_count = sum(1 for o in objects if not o.is_custom)
            print(f"Selected {std_count} standard objects.")

        elif command == "select" and indices:
            # Toggle selection for specified indices
            for idx in indices:
                if 1 <= idx <= len(objects):
                    objects[idx - 1].selected = not objects[idx - 1].selected

            toggled = [objects[i - 1].api_name for i in indices if 1 <= i <= len(objects)]
            print(f"Toggled: {', '.join(toggled[:5])}{'...' if len(toggled) > 5 else ''}")

        else:
            print("Invalid input. Type 'help' for options.")


def confirm_selection(selected_objects: List[str]) -> bool:
    """Ask user to confirm their selection before proceeding."""
    print("\n" + "=" * 60)
    print("CONFIRM SELECTION")
    print("=" * 60)
    print(f"\nYou selected {len(selected_objects)} objects:")

    # Show first 10, then summarize
    for i, obj in enumerate(selected_objects[:10], 1):
        print(f"  {i}. {obj}")

    if len(selected_objects) > 10:
        print(f"  ... and {len(selected_objects) - 10} more")

    print()
    try:
        response = input("Proceed with scan? [Y/n]: ").strip().lower()
        return response in ["", "y", "yes"]
    except (EOFError, KeyboardInterrupt):
        return False
