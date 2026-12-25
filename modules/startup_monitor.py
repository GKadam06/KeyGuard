
import os
import winreg

from pathlib import Path


# Common Windows startup registry locations
REGISTRY_KEYS = [
    (
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "Current User Registry"
    ),
    (
        winreg.HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "Local Machine Registry"
    )
]


# Startup folders
STARTUP_FOLDERS = [
    (
        Path(os.environ.get("APPDATA", "")) /
        "Microsoft/Windows/Start Menu/Programs/Startup",
        "Current User Startup Folder"
    ),
    (
        Path(os.environ.get("PROGRAMDATA", "")) /
        "Microsoft/Windows/Start Menu/Programs/Startup",
        "All Users Startup Folder"
    )
]


TEMP_LOCATIONS = [
    os.environ.get("TEMP", ""),
    os.environ.get("TMP", "")
]


USER_WRITABLE_LOCATIONS = [
    os.environ.get("LOCALAPPDATA", ""),
    os.environ.get("APPDATA", ""),
    os.path.join(os.environ.get("USERPROFILE", ""), "Downloads"),
    os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
]


def is_inside_directory(file_path, directory):

    if not file_path or not directory:
        return False

    try:

        file_path = os.path.normcase(
            os.path.abspath(file_path)
        )

        directory = os.path.normcase(
            os.path.abspath(directory)
        )

        return os.path.commonpath(
            [file_path, directory]
        ) == directory

    except (ValueError, OSError):
        return False


def get_startup_risk(command):

    reasons = []
    risk_score = 0

    command = command or ""

    command_lower = command.lower()

    # Check temporary directory references
    for location in TEMP_LOCATIONS:

        if location and os.path.normcase(location.lower()) in command_lower:

            reasons.append(
                "Startup command references a temporary directory"
            )

            risk_score += 2
            break

    # Check user-writable directory references
    for location in USER_WRITABLE_LOCATIONS:

        if location and os.path.normcase(location.lower()) in command_lower:

            reasons.append(
                "Startup command references a user-writable directory"
            )

            risk_score += 1
            break

    # Assign risk level
    if risk_score >= 3:

        risk_level = "High"

    elif risk_score >= 1:

        risk_level = "Medium"

    else:

        risk_level = "Low"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": reasons
    }


def get_startup_entries():

    entries = []

    # Read registry startup entries
    for root_key, sub_key, source in REGISTRY_KEYS:

        try:

            with winreg.OpenKey(
                root_key,
                sub_key,
                0,
                winreg.KEY_READ
            ) as key:

                index = 0

                while True:

                    try:

                        name, command, _ = winreg.EnumValue(
                            key,
                            index
                        )

                        risk = get_startup_risk(command)

                        entries.append({
                            "name": name,
                            "command": command,
                            "source": source,
                            "status": risk["risk_level"],
                            "risk_score": risk["risk_score"],
                            "risk_level": risk["risk_level"],
                            "reasons": risk["reasons"]
                        })

                        index += 1

                    except OSError:
                        break

        except (OSError, PermissionError):
            continue

    # Read startup folders
    for folder, source in STARTUP_FOLDERS:

        if not folder.exists():
            continue

        try:

            for file_path in folder.iterdir():

                if file_path.is_file():

                    command = str(file_path)

                    risk = get_startup_risk(command)

                    entries.append({
                        "name": file_path.name,
                        "command": command,
                        "source": source,
                        "status": risk["risk_level"],
                        "risk_score": risk["risk_score"],
                        "risk_level": risk["risk_level"],
                        "reasons": risk["reasons"]
                    })

        except (OSError, PermissionError):
            continue

    return entries
