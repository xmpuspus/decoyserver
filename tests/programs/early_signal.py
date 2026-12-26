"""Sends decoyserver a signal when its command has just started. python3 early_signal.py NUMBER FILE"""

import os
import subprocess
import sys
from pathlib import Path

from decoyserver import cli


class EarlySignal(subprocess.Popen):
    """The signal comes before the tool knows the process number of its command."""

    def __init__(self, words, **options):
        super().__init__(words, **options)
        if words[0] == "sleep":
            Path(sys.argv[2]).write_text(str(self.pid))
            os.kill(os.getpid(), int(sys.argv[1]))


subprocess.Popen = EarlySignal
sys.exit(cli.main(["postgres", "--", "sleep", "60"]))
