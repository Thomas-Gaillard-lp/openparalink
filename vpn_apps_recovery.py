# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure recovery state helpers; no privileged actions."""
import time
class Recovery:
    def __init__(self):
        self.target=None
        self.attempts=0
        self.due=None
        self.failures=0
        self.sample=None
    def reset(self,target=None):
        self.__init__()
        self.target=target
    def health(self, sample, now=None):
        now=time.monotonic() if now is None else now
        if sample.get('checked')==self.sample:
            return False
        self.sample=sample.get('checked')
        if sample.get('ok'):
            self.failures=0
            self.attempts=0
            self.due=None
        else:
            self.failures+=1
        return self.failures>=3
    def schedule(self,now=None):
        now=time.monotonic() if now is None else now
        if self.target and self.due is None and self.attempts<3:
            self.due=now+(30,60,120)[self.attempts]
    def ready(self,online,now=None):
        now=time.monotonic() if now is None else now
        return online and self.due is not None and now>=self.due and self.attempts<3
    def take(self):
        self.attempts+=1
        self.due=None
        self.failures=0
        self.sample=None
        return self.target
