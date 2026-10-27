import subprocess


def show_version():
    return subprocess.run("python --version", shell=True, check=True)
