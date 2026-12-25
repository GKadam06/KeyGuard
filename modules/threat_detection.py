
import os


# Common writable locations in Windows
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
    """Check whether a file is inside a directory."""

    if not file_path or not directory:
        return False

    try:
        file_path = os.path.normcase(os.path.abspath(file_path))
        directory = os.path.normcase(os.path.abspath(directory))

        return os.path.commonpath(
            [file_path, directory]
        ) == directory

    except (ValueError, OSError):
        return False


def analyze_process(process):
    """Analyze a process using basic security indicators."""

    reasons = []
    risk_score = 0

    path = process.get("exe") or ""

    # Check executable path availability
    if not path or path.lower() == "unavailable":

        reasons.append(
            "Executable path unavailable; assessment is limited"
        )

    else:

        # Check temporary directories
        for location in TEMP_LOCATIONS:

            if is_inside_directory(path, location):

                reasons.append(
                    "Process running from a temporary directory"
                )

                risk_score += 2
                break

        # Check other user-writable directories
        for location in USER_WRITABLE_LOCATIONS:

            if is_inside_directory(path, location):

                reasons.append(
                    "Process running from a user-writable directory"
                )

                risk_score += 1
                break

        # Check whether executable file exists
        if not os.path.isfile(path):

            reasons.append(
                "Executable file could not be verified"
            )

            risk_score += 1

        # Check executable extension
        extension = os.path.splitext(path)[1].lower()

        if extension and extension != ".exe":

            reasons.append(
                "Unexpected executable file extension"
            )

            risk_score += 1

    # Determine risk level
    if risk_score >= 4:

        risk_level = "High"

    elif risk_score >= 2:

        risk_level = "Medium"

    else:

        risk_level = "Low"

    return {
        **process,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": reasons
    }


def analyze_all_processes(processes):
    """Analyze all running processes."""

    analyzed_processes = []

    for process in processes:

        result = analyze_process(process)

        analyzed_processes.append(result)

    return analyzed_processes
