
import psutil


def get_running_processes():
    processes = []

    for process in psutil.process_iter(
        ['pid', 'name', 'username', 'memory_info', 'exe']
    ):
        try:
            info = process.info

            memory = info['memory_info']

            memory_mb = (
                round(memory.rss / (1024 * 1024), 2)
                if memory else 0
            )

            processes.append({
                'pid': info['pid'],
                'name': info['name'] or 'Unknown',
                'username': info['username'] or 'Unknown',
                'memory': memory_mb,
                'exe': info['exe'] or 'Unavailable'
            })

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    processes.sort(
        key=lambda item: item['memory'],
        reverse=True
    )

    return processes
