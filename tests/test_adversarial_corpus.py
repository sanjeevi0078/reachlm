"""Adversarial corpus: small programs written by Claude to break the static tier.

LIVE: the vulnerable call really runs, so it must never be "unreachable".
DEAD: it never runs, so it should be dismissed.
Labels are confirmed by executing each program. The programs are synthetic and were
partly used during development, so results are not a real-world error rate."""
import subprocess
import sys

import pytest

from reachlm.config import Config
from reachlm.models import (
    Advisory, AdjudicationStatus, Dependency, Finding, StaticVerdict,
)
from reachlm.scoring import adjudicate
from reachlm.static import StaticAnalyzer

STUB = "def load(x):\n    return x if isinstance(x, str) else 'a'\ndef safe_load(x):\n    return x\n"
LIVE = {'import_as': {'app': 'from yaml import load as yl\ndef handle(x):\n    return yl(x)\n'},
 'local_import': {'app': 'def handle(x):\n    import yaml\n    return yaml.load(x)\n'},
 'try_import': {'app': 'try:\n'
                       '    import yaml as y\n'
                       'except ImportError:\n'
                       '    y=None\n'
                       'def handle(x):\n'
                       '    return y.load(x)\n'},
 'partial': {'app': 'from functools import partial\n'
                    'import yaml\n'
                    'def parse(x):\n'
                    '    return yaml.load(x)\n'
                    'def handle(x):\n'
                    '    g=partial(parse,x)\n'
                    '    return g()\n'},
 'closure': {'app': 'import yaml\n'
                    'def make():\n'
                    '    def inner(x):\n'
                    '        return yaml.load(x)\n'
                    '    return inner\n'
                    'def handle(x):\n'
                    '    return make()(x)\n'},
 'super_call': {'app': 'import yaml\n'
                       'class A:\n'
                       '    def go(self,x):\n'
                       '        return yaml.load(x)\n'
                       'class B(A):\n'
                       '    def go(self,x):\n'
                       '        return super().go(x)\n'
                       'def handle(x):\n'
                       '    return B().go(x)\n'},
 'property': {'app': 'import yaml\n'
                     'class A:\n'
                     '    @property\n'
                     '    def cfg(self):\n'
                     "        return yaml.load('a')\n"
                     'def handle(x):\n'
                     '    return A().cfg\n'},
 'dunder_call': {'app': 'import yaml\n'
                        'class A:\n'
                        '    def __call__(self,x):\n'
                        '        return yaml.load(x)\n'
                        'def handle(x):\n'
                        '    a=A()\n'
                        '    return a(x)\n'},
 'context_mgr': {'app': 'import yaml\n'
                        'class A:\n'
                        '    def __enter__(self):\n'
                        "        return yaml.load('a')\n"
                        '    def __exit__(self,*a):\n'
                        '        pass\n'
                        'def handle(x):\n'
                        '    with A() as c:\n'
                        '        return c\n'},
 'dunder_str': {'app': 'import yaml\n'
                       'class A:\n'
                       '    def __str__(self):\n'
                       "        return yaml.load('a')\n"
                       'def handle(x):\n'
                       '    return str(A())\n'},
 'dunder_add': {'app': 'import yaml\n'
                       'class A:\n'
                       '    def __add__(self,o):\n'
                       "        return yaml.load('a')\n"
                       'def handle(x):\n'
                       '    return A()+1\n'},
 'dunder_iter': {'app': 'import yaml\n'
                        'class A:\n'
                        '    def __iter__(self):\n'
                        "        yaml.load('a')\n"
                        '        return iter([])\n'
                        'def handle(x):\n'
                        '    return list(A())\n'},
 'post_init': {'app': 'import yaml\n'
                      'from dataclasses import dataclass\n'
                      '@dataclass\n'
                      'class A:\n'
                      '    n:int=1\n'
                      '    def __post_init__(self):\n'
                      "        yaml.load('a')\n"
                      'def handle(x):\n'
                      '    return A()\n'},
 'init_subclass': {'app': 'import yaml\n'
                          'class A:\n'
                          '    def __init_subclass__(cls):\n'
                          "        yaml.load('a')\n"
                          'class B(A):\n'
                          '    pass\n'
                          'def handle(x):\n'
                          '    return x\n'},
 'lambda_dict': {'app': 'import yaml\n'
                        "H={'p':lambda x: yaml.load(x)}\n"
                        'def handle(x):\n'
                        "    return H['p'](x)\n"},
 'loop_handlers': {'app': 'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'FS=[parse]\n'
                          'def handle(x):\n'
                          '    for f in FS:\n'
                          '        x=f(x)\n'
                          '    return x\n'},
 'thread': {'app': 'import threading\n'
                   'import yaml\n'
                   'def parse(x):\n'
                   '    return yaml.load(x)\n'
                   'def handle(x):\n'
                   '    t=threading.Thread(target=parse,args=(x,))\n'
                   '    t.start(); t.join()\n'},
 'sort_key': {'app': 'import yaml\n'
                     'def parse(x):\n'
                     '    return yaml.load(x)\n'
                     'def handle(x):\n'
                     '    return sorted([x],key=parse)\n'},
 'attr_fn': {'app': 'import yaml\n'
                    'def parse(x):\n'
                    '    return yaml.load(x)\n'
                    'class S:\n'
                    '    def __init__(self):\n'
                    '        self.fn=parse\n'
                    '    def go(self,x):\n'
                    '        return self.fn(x)\n'
                    'def handle(x):\n'
                    '    return S().go(x)\n'},
 'globals_name': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         "def handle(x,n='parse'):\n"
                         '    return globals()[n](x)\n'},
 'vars_mod': {'app': "import plug\ndef handle(x,n='parse'):\n    return vars(plug)[n](x)\n",
              'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'default_arg': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x,f=parse):\n'
                        '    return f(x)\n'},
 'monkeypatch': {'app': 'import plug\n'
                        'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'plug.run=parse\n'
                        'def handle(x):\n'
                        '    return plug.run(x)\n',
                 'plug': 'def run(x):\n    return x\n'},
 'getattr_reexport': {'app': "import handlers\ndef handle(x,n='parse'):\n    return getattr(handlers,n)(x)\n",
                      'handlers': 'from impl import parse\n',
                      'impl': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'getattr_const_sink': {'app': "import yaml\ndef handle(x):\n    return getattr(yaml,'load')(x)\n"},
 'getattr_dyn_sink': {'app': "import yaml\ndef handle(x,n='load'):\n    return getattr(yaml,n)(x)\n"},
 'methodcaller': {'app': 'import yaml\n'
                         'from operator import methodcaller\n'
                         'class A:\n'
                         '    def go(self):\n'
                         "        return yaml.load('a')\n"
                         'def handle(x):\n'
                         "    return methodcaller('go')(A())\n"},
 'sys_modules': {'app': "import sys,yaml\ndef handle(x):\n    return sys.modules['yaml'].load(x)\n"},
 'mod_getattr': {'app': 'import plug\ndef handle(x):\n    return plug.anything\n',
                 'plug': "import yaml\ndef __getattr__(n):\n    return yaml.load('a')\n"},
 'own_decorator': {'app': 'import yaml\n'
                          'def deco(f):\n'
                          '    def w(x):\n'
                          '        yaml.load(x)\n'
                          '        return f(x)\n'
                          '    return w\n'
                          '@deco\n'
                          'def handle(x):\n'
                          '    return x\n'},
 'walrus_comp': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x):\n'
                        '    return [parse(i) for i in [x]]\n'},
 'reexport_pkg': {'app': 'from compat import y\ndef handle(x):\n    return y.load(x)\n',
                  'compat': 'import yaml as y\n'},
 'star_compat': {'app': 'from compat import *\ndef handle(x):\n    return yaml.load(x)\n',
                 'compat': 'import yaml\n'},
 'exec_str': {'app': 'import yaml\n'
                     'def parse(x):\n'
                     '    return yaml.load(x)\n'
                     'def handle(x):\n'
                     '    d={}\n'
                     '    exec(\'r=parse("a")\',globals(),d)\n'},
 'staticmethod': {'app': 'import yaml\n'
                         'class A:\n'
                         '    @staticmethod\n'
                         '    def go(x):\n'
                         '        return yaml.load(x)\n'
                         'def handle(x):\n'
                         '    return A.go(x)\n'},
 'classmethod_factory': {'app': 'import yaml\n'
                                'class A:\n'
                                '    @classmethod\n'
                                '    def make(cls,x):\n'
                                '        yaml.load(x)\n'
                                '        return cls()\n'
                                'def handle(x):\n'
                                '    return A.make(x)\n'},
 'descriptor': {'app': 'import yaml\n'
                       'class D:\n'
                       '    def __get__(self,o,t):\n'
                       "        return yaml.load('a')\n"
                       'class A:\n'
                       '    v=D()\n'
                       'def handle(x):\n'
                       '    return A().v\n'},
 'eq_dunder': {'app': 'import yaml\n'
                      'class A:\n'
                      '    def __eq__(self,o):\n'
                      "        yaml.load('a'); return True\n"
                      'def handle(x):\n'
                      '    return A()==x\n'},
 'contains': {'app': 'import yaml\n'
                     'class A:\n'
                     '    def __contains__(self,o):\n'
                     "        yaml.load('a'); return True\n"
                     'def handle(x):\n'
                     '    return x in A()\n'},
 'getitem': {'app': 'import yaml\n'
                    'class A:\n'
                    '    def __getitem__(self,k):\n'
                    "        return yaml.load('a')\n"
                    'def handle(x):\n'
                    '    a=A()\n'
                    '    return a[x]\n'},
 'len_bool': {'app': 'import yaml\n'
                     'class A:\n'
                     '    def __bool__(self):\n'
                     "        yaml.load('a'); return True\n"
                     'def handle(x):\n'
                     '    a=A()\n'
                     '    if a:\n'
                     '        return 1\n'},
 'fstring': {'app': 'import yaml\n'
                    'class A:\n'
                    '    def __format__(self,s):\n'
                    "        return yaml.load('a')\n"
                    'def handle(x):\n'
                    "    return f'{A()}'\n"},
 'set_name': {'app': 'import yaml\n'
                     'class D:\n'
                     '    def __set_name__(self,o,n):\n'
                     "        yaml.load('a')\n"
                     'class A:\n'
                     '    v=D()\n'
                     'def handle(x):\n'
                     '    return x\n'},
 'setattr_hook': {'app': 'import yaml\n'
                         'class A:\n'
                         '    def __setattr__(self,k,v):\n'
                         "        yaml.load('a')\n"
                         'def handle(x):\n'
                         '    a=A()\n'
                         '    a.z=1\n'},
 'for_iter_next': {'app': 'import yaml\n'
                          'class A:\n'
                          '    n=0\n'
                          '    def __iter__(self):\n'
                          '        return self\n'
                          '    def __next__(self):\n'
                          "        yaml.load('a')\n"
                          '        raise StopIteration\n'
                          'def handle(x):\n'
                          '    for i in A():\n'
                          '        pass\n'},
 'generator': {'app': 'import yaml\n'
                      'def g(x):\n'
                      '    yield yaml.load(x)\n'
                      'def handle(x):\n'
                      '    return [i for i in g(x)]\n'},
 'async_run': {'app': 'import yaml,asyncio\n'
                      'async def g(x):\n'
                      '    return yaml.load(x)\n'
                      'def handle(x):\n'
                      '    return asyncio.run(g(x))\n'},
 'lambda_var': {'app': 'import yaml\ndef handle(x):\n    f=lambda z: yaml.load(z)\n    return f(x)\n'},
 'tuple_unpack': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         'def ok(x):\n'
                         '    return x\n'
                         'def handle(x):\n'
                         '    a,b=ok,parse\n'
                         '    return b(x)\n'},
 'ternary': {'app': 'import yaml\n'
                    'def parse(x):\n'
                    '    return yaml.load(x)\n'
                    'def ok(x):\n'
                    '    return x\n'
                    'def handle(x):\n'
                    '    return (parse if x else ok)(x)\n'},
 'returned_fn': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'def pick():\n'
                        '    return parse\n'
                        'def handle(x):\n'
                        '    return pick()(x)\n'},
 'kwargs_cb': {'app': 'import yaml\n'
                      'def parse(x):\n'
                      '    return yaml.load(x)\n'
                      'def run(x,**k):\n'
                      "    return k['cb'](x)\n"
                      'def handle(x):\n'
                      '    return run(x,cb=parse)\n'},
 'dict_values': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        "H={'p':parse}\n"
                        'def handle(x):\n'
                        '    for f in H.values():\n'
                        '        f(x)\n'},
 'nested_dict': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        "H={'a':{'p':parse}}\n"
                        'def handle(x):\n'
                        "    return H['a']['p'](x)\n"},
 'dict_update': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'H={}\n'
                        'H.update(p=parse)\n'
                        'def handle(x):\n'
                        "    return H['p'](x)\n"},
 'append_reg': {'app': 'import yaml\n'
                       'def parse(x):\n'
                       '    return yaml.load(x)\n'
                       'H=[]\n'
                       'H.append(parse)\n'
                       'def handle(x):\n'
                       '    return H[0](x)\n'},
 'global_reassign': {'app': 'import yaml\n'
                            'def parse(x):\n'
                            '    return yaml.load(x)\n'
                            'cur=None\n'
                            'def setup():\n'
                            '    global cur\n'
                            '    cur=parse\n'
                            'def handle(x):\n'
                            '    setup()\n'
                            '    return cur(x)\n'},
 'mixin': {'app': 'import yaml\n'
                  'class M:\n'
                  '    def tpl(self,x):\n'
                  '        return self.hook(x)\n'
                  'class A(M):\n'
                  '    def hook(self,x):\n'
                  '        return yaml.load(x)\n'
                  'def handle(x):\n'
                  '    return A().tpl(x)\n'},
 'attr_obj': {'app': 'import yaml\n'
                     'class S:\n'
                     '    def go(self,x):\n'
                     '        return yaml.load(x)\n'
                     'class A:\n'
                     '    def __init__(self):\n'
                     '        self.s=S()\n'
                     '    def run(self,x):\n'
                     '        return self.s.go(x)\n'
                     'def handle(x):\n'
                     '    return A().run(x)\n'},
 'param_obj': {'app': 'import yaml\n'
                      'class S:\n'
                      '    def go(self,x):\n'
                      '        return yaml.load(x)\n'
                      'def use(s,x):\n'
                      '    return s.go(x)\n'
                      'def handle(x):\n'
                      '    return use(S(),x)\n'},
 'bound_method': {'app': 'import yaml\n'
                         'class S:\n'
                         '    def go(self,x):\n'
                         '        return yaml.load(x)\n'
                         'def handle(x):\n'
                         '    f=S().go\n'
                         '    return f(x)\n'},
 'finally_exc': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x):\n'
                        '    try:\n'
                        '        raise ValueError\n'
                        '    except ValueError:\n'
                        '        return parse(x)\n'},
 'match_stmt': {'app': 'import yaml\n'
                       'def parse(x):\n'
                       '    return yaml.load(x)\n'
                       'def handle(x):\n'
                       '    match x:\n'
                       "        case 'a':\n"
                       '            return parse(x)\n'},
 'singledispatch': {'app': 'import yaml\n'
                           'from functools import singledispatch\n'
                           '@singledispatch\n'
                           'def f(x):\n'
                           '    return x\n'
                           '@f.register\n'
                           'def _(x: str):\n'
                           '    return yaml.load(x)\n'
                           'def handle(x):\n'
                           '    return f(x)\n'},
 'lru_cache': {'app': 'import yaml\n'
                      'from functools import lru_cache\n'
                      '@lru_cache\n'
                      'def f(x):\n'
                      '    return yaml.load(x)\n'
                      'def handle(x):\n'
                      '    return f(x)\n'},
 'reduce': {'app': 'from functools import reduce\n'
                   'import yaml\n'
                   'def m(a,b):\n'
                   '    return yaml.load(b)\n'
                   'def handle(x):\n'
                   '    return reduce(m,[x,x])\n'},
 'executor': {'app': 'from concurrent.futures import ThreadPoolExecutor\n'
                     'import yaml\n'
                     'def parse(x):\n'
                     '    return yaml.load(x)\n'
                     'def handle(x):\n'
                     '    with ThreadPoolExecutor() as e:\n'
                     '        return e.submit(parse,x).result()\n'},
 'atexit_like': {'app': 'import weakref\n'
                        'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'class A: pass\n'
                        'def handle(x):\n'
                        '    a=A()\n'
                        '    f=weakref.finalize(a,parse,x)\n'
                        '    f()\n'},
 're_sub_cb': {'app': 'import re,yaml\n'
                      'def cb(m):\n'
                      '    return yaml.load(m.group())\n'
                      'def handle(x):\n'
                      "    return re.sub('a',cb,x)\n"},
 'json_hook': {'app': 'import json,yaml\n'
                      'def cb(d):\n'
                      "    return yaml.load('a')\n"
                      'def handle(x):\n'
                      '    return json.loads(\'{"a":1}\',object_hook=cb)\n'},
 'logging_handler': {'app': 'import logging,yaml\n'
                            'class H(logging.Handler):\n'
                            '    def emit(self,r):\n'
                            "        yaml.load('a')\n"
                            "log=logging.getLogger('q')\n"
                            'log.addHandler(H())\n'
                            'def handle(x):\n'
                            "    log.warning('x')\n"},
 'thread_subclass': {'app': 'import threading,yaml\n'
                            'class T(threading.Thread):\n'
                            '    def run(self):\n'
                            "        yaml.load('a')\n"
                            'def handle(x):\n'
                            '    t=T()\n'
                            '    t.start(); t.join()\n'},
 'json_encoder': {'app': 'import json,yaml\n'
                         'class E(json.JSONEncoder):\n'
                         '    def default(self,o):\n'
                         "        return yaml.load('a')\n"
                         'def handle(x):\n'
                         '    return json.dumps(object(),cls=E)\n'},
 'ast_visitor': {'app': 'import ast,yaml\n'
                        'class V(ast.NodeVisitor):\n'
                        '    def visit_Name(self,n):\n'
                        "        yaml.load('a')\n"
                        'def handle(x):\n'
                        '    V().visit(ast.parse(x))\n'},
 'enum_missing': {'app': 'import enum,yaml\n'
                         'class E(enum.Enum):\n'
                         '    A=1\n'
                         '    @classmethod\n'
                         '    def _missing_(cls,v):\n'
                         "        yaml.load('a')\n"
                         '        return cls.A\n'
                         'def handle(x):\n'
                         '    return E(x)\n'},
 'sink_as_arg': {'app': 'import yaml\ndef handle(x):\n    return list(map(yaml.load,[x]))\n'},
 'partial_sink': {'app': 'import yaml\n'
                         'from functools import partial\n'
                         'L=partial(yaml.load)\n'
                         'def handle(x):\n'
                         '    return L(x)\n'},
 'dotted_import': {'app': 'import importlib\n'
                          'def handle(x):\n'
                          "    m=importlib.import_module('yaml')\n"
                          '    return m.load(x)\n'},
 'dunder_import': {'app': "def handle(x):\n    return __import__('yaml').load(x)\n"},
 'attr_module': {'app': 'import yaml\nclass C:\n    y=yaml\ndef handle(x):\n    return C.y.load(x)\n'},
 'mod_in_dict': {'app': "import yaml\nB={'y':yaml}\ndef handle(x):\n    return B['y'].load(x)\n"},
 'mod_param': {'app': 'import yaml\n'
                      'def use(m,x):\n'
                      '    return m.load(x)\n'
                      'def handle(x):\n'
                      '    return use(yaml,x)\n'},
 'local_mod_alias': {'app': 'import yaml\ndef handle(x):\n    m=yaml\n    return m.load(x)\n'},
 'type_checking_try': {'app': 'def handle(x):\n    from yaml import load\n    return load(x)\n'},
 'attrgetter': {'app': 'import yaml\n'
                       'from operator import attrgetter\n'
                       'def handle(x):\n'
                       "    return attrgetter('load')(yaml)(x)\n"},
 'locals_exec': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x):\n'
                        "    return eval('parse(x)')\n"},
 'deep_chain': {'app': 'import yaml\n'
                       'def parse(x):\n'
                       '    return yaml.load(x)\n'
                       'def a1(x,f):\n'
                       '    return a2(x,f)\n'
                       'def a2(x,f):\n'
                       '    return a3(x,f)\n'
                       'def a3(x,f):\n'
                       '    return a4(x,f)\n'
                       'def a4(x,f):\n'
                       '    return a5(x,f)\n'
                       'def a5(x,f):\n'
                       '    return a6(x,f)\n'
                       'def a6(x,f):\n'
                       '    return f(x)\n'
                       'def handle(x):\n'
                       '    return a1(x,parse)\n'},
 'fn_in_obj_in_list': {'app': 'import yaml\n'
                              'def parse(x):\n'
                              '    return yaml.load(x)\n'
                              'class J:\n'
                              '    def __init__(self,f):\n'
                              '        self.f=f\n'
                              'Q=[J(parse)]\n'
                              'def handle(x):\n'
                              '    return [j.f(x) for j in Q]\n'},
 'nested_closure2': {'app': 'import yaml\n'
                            'def outer():\n'
                            '    def mid():\n'
                            '        def inn(x):\n'
                            '            return yaml.load(x)\n'
                            '        return inn\n'
                            '    return mid\n'
                            'def handle(x):\n'
                            '    return outer()()(x)\n'},
 'dict_comp_registry': {'app': 'import yaml\n'
                               'def parse(x):\n'
                               '    return yaml.load(x)\n'
                               'H={f.__name__:f for f in [parse]}\n'
                               'def handle(x):\n'
                               "    return H['parse'](x)\n"},
 'cross_mod_registry': {'app': "import reg, plug\ndef handle(x):\n    return reg.run('p',x)\n",
                        'reg': 'R={}\n'
                               'def register(n):\n'
                               '    def d(f):\n'
                               '        R[n]=f\n'
                               '        return f\n'
                               '    return d\n'
                               'def run(n,x):\n'
                               '    return R[n](x)\n',
                        'plug': 'import yaml\n'
                                'from reg import register\n'
                                "@register('p')\n"
                                'def parse(x):\n'
                                '    return yaml.load(x)\n'},
 'subclasses_walk': {'app': 'import yaml\n'
                            'class B: pass\n'
                            'class C(B):\n'
                            '    def go(self,x):\n'
                            '        return yaml.load(x)\n'
                            'def handle(x):\n'
                            '    for c in B.__subclasses__():\n'
                            '        c().go(x)\n'},
 'class_by_getattr': {'app': "import plug\ndef handle(x,n='C'):\n    return getattr(plug,n)().go(x)\n",
                      'plug': 'import yaml\nclass C:\n    def go(self,x):\n        return yaml.load(x)\n'},
 'class_in_dict': {'app': 'import yaml\n'
                          'class C:\n'
                          '    def go(self,x):\n'
                          '        return yaml.load(x)\n'
                          "K={'c':C}\n"
                          'def handle(x):\n'
                          "    return K['c']().go(x)\n"},
 'getattr_self': {'app': 'import yaml\n'
                         'class C:\n'
                         '    def do_load(self,x):\n'
                         '        return yaml.load(x)\n'
                         '    def run(self,c,x):\n'
                         "        return getattr(self,'do_'+c)(x)\n"
                         'def handle(x):\n'
                         "    return C().run('load',x)\n"},
 'cmd_loop': {'app': 'import cmd,yaml\n'
                     'class C(cmd.Cmd):\n'
                     '    def do_p(self,a):\n'
                     "        yaml.load('a')\n"
                     'def handle(x):\n'
                     "    C().onecmd('p a')\n"},
 'unittest_style': {'app': 'import http.server,yaml\n'
                           'class H(dict):\n'
                           '    def __missing__(self,k):\n'
                           "        return yaml.load('a')\n"
                           'def handle(x):\n'
                           "    return H()['z']\n"},
 'pickle_reduce': {'app': 'import copy,yaml\n'
                          'class A:\n'
                          '    def __deepcopy__(self,m):\n'
                          "        yaml.load('a')\n"
                          '        return self\n'
                          'def handle(x):\n'
                          '    return copy.deepcopy(A())\n'},
 'mod_kwarg_default': {'app': 'import yaml\n'
                              'def use(x,m=yaml):\n'
                              '    return m.load(x)\n'
                              'def handle(x):\n'
                              '    return use(x)\n'},
 'mod_on_self': {'app': 'import yaml\n'
                        'class A:\n'
                        '    def __init__(self):\n'
                        '        self.y=yaml\n'
                        '    def go(self,x):\n'
                        '        return self.y.load(x)\n'
                        'def handle(x):\n'
                        '    return A().go(x)\n'},
 'mod_returned': {'app': 'def lib():\n'
                         '    import yaml\n'
                         '    return yaml\n'
                         'def handle(x):\n'
                         '    return lib().load(x)\n'},
 'mod_in_list': {'app': 'import yaml,json\nMS=[json,yaml]\ndef handle(x):\n    return MS[1].load(x)\n'},
 'mod_vars': {'app': "import yaml\ndef handle(x):\n    return vars(yaml)['load'](x)\n"},
 'mod_dict': {'app': "import yaml\ndef handle(x):\n    return yaml.__dict__['load'](x)\n"},
 'mod_getattribute': {'app': 'import yaml\n'
                             'def handle(x):\n'
                             "    return object.__getattribute__(yaml,'load')(x)\n"},
 'mod_fstring_attr': {'app': "import yaml\ndef handle(x,k='ad'):\n    return getattr(yaml,f'lo{k}')(x)\n"},
 'getattr_const_var': {'app': "import yaml\nN='load'\ndef handle(x):\n    return getattr(yaml,N)(x)\n"},
 'import_module_var': {'app': 'import importlib\n'
                              "N='yaml'\n"
                              'def handle(x):\n'
                              '    return importlib.import_module(N).load(x)\n'},
 'aliased_import_module': {'app': 'from importlib import import_module as im\n'
                                  "def handle(x,n='yaml'):\n"
                                  '    return im(n).load(x)\n'},
 'aliased_exec': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         'run=exec\n'
                         'def handle(x):\n'
                         '    run(\'parse("a")\')\n'},
 'builtins_eval': {'app': 'import builtins\n'
                          'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'def handle(x):\n'
                          "    return builtins.eval('parse(x)')\n"},
 'builtins_getattr': {'app': 'import builtins\n'
                             'import yaml\n'
                             'def parse(x):\n'
                             '    return yaml.load(x)\n'
                             'def handle(x):\n'
                             '    return getattr(builtins,\'ev\'+\'al\')(\'parse("a")\',globals())\n'},
 'runpy': {'app': 'import runpy,os\n'
                  'def handle(x):\n'
                  "    runpy.run_path(os.path.join(os.path.dirname(__file__),'scr.py'))\n",
           'scr': "import yaml\nyaml.load('a')\n"},
 'spec_loader': {'app': 'import importlib.util,os\n'
                        'def handle(x):\n'
                        '    '
                        "s=importlib.util.spec_from_file_location('scr',os.path.join(os.path.dirname(__file__),'scr.py'))\n"
                        '    m=importlib.util.module_from_spec(s)\n'
                        '    s.loader.exec_module(m)\n',
                 'scr': "import yaml\nyaml.load('a')\n"},
 'pkgutil_plugins': {'app': 'import pkgutil,importlib,os\n'
                            'def handle(x):\n'
                            '    for m in pkgutil.iter_modules([os.path.dirname(__file__)]):\n'
                            "        if m.name.startswith('pl_'):\n"
                            '            importlib.import_module(m.name)\n',
                     'pl_a': "import yaml\nyaml.load('a')\n"},
 'if_assign_fn': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         'import sys\n'
                         'if sys.version_info>(3,):\n'
                         '    act=parse\n'
                         'else:\n'
                         '    act=len\n'
                         'def handle(x):\n'
                         '    return act(x)\n'},
 'def_in_if': {'app': 'import yaml,sys\n'
                      'if sys.version_info>(3,):\n'
                      '    def act(x):\n'
                      '        return yaml.load(x)\n'
                      'else:\n'
                      '    def act(x):\n'
                      '        return x\n'
                      'def handle(x):\n'
                      '    return act(x)\n'},
 'def_twice': {'app': 'import yaml\n'
                      'def act(x):\n'
                      '    return x\n'
                      'def act(x):\n'
                      '    return yaml.load(x)\n'
                      'def handle(x):\n'
                      '    return act(x)\n'},
 'def_in_try': {'app': 'import yaml\n'
                       'try:\n'
                       '    import nope_zz\n'
                       '    def act(x):\n'
                       '        return x\n'
                       'except ImportError:\n'
                       '    def act(x):\n'
                       '        return yaml.load(x)\n'
                       'def handle(x):\n'
                       '    return act(x)\n'},
 'local_class': {'app': 'import yaml\n'
                        'def handle(x):\n'
                        '    class C:\n'
                        '        def go(self):\n'
                        '            return yaml.load(x)\n'
                        '    return C().go()\n'},
 'chained_obj': {'app': 'import yaml\n'
                        'class B:\n'
                        '    def __init__(self):\n'
                        '        self.v=0\n'
                        '    def one(self):\n'
                        '        return self\n'
                        '    def two(self):\n'
                        "        return yaml.load('a')\n"
                        'def handle(x):\n'
                        '    return B().one().one().two()\n'},
 'ctx_decorator': {'app': 'import yaml\n'
                          'from contextlib import contextmanager\n'
                          '@contextmanager\n'
                          'def c(x):\n'
                          '    yaml.load(x)\n'
                          '    yield\n'
                          'def handle(x):\n'
                          '    with c(x):\n'
                          '        pass\n'},
 'cached_property': {'app': 'import yaml\n'
                            'from functools import cached_property\n'
                            'class A:\n'
                            '    @cached_property\n'
                            '    def c(self):\n'
                            "        return yaml.load('a')\n"
                            'def handle(x):\n'
                            '    return A().c\n'},
 'property_setter': {'app': 'import yaml\n'
                            'class A:\n'
                            '    @property\n'
                            '    def c(self):\n'
                            '        return 1\n'
                            '    @c.setter\n'
                            '    def c(self,v):\n'
                            "        yaml.load('a')\n"
                            'def handle(x):\n'
                            '    a=A()\n'
                            '    a.c=2\n'},
 'property_fn_style': {'app': 'import yaml\n'
                              'class A:\n'
                              '    def _g(self):\n'
                              "        return yaml.load('a')\n"
                              '    c=property(_g)\n'
                              'def handle(x):\n'
                              '    return A().c\n'},
 'signal_like_obs': {'app': 'import yaml\n'
                            'def parse(x):\n'
                            '    return yaml.load(x)\n'
                            'class Sig:\n'
                            '    def __init__(self):\n'
                            '        self.h=[]\n'
                            '    def connect(self,f):\n'
                            '        self.h.append(f)\n'
                            '    def send(self,x):\n'
                            '        for f in self.h:\n'
                            '            f(x)\n'
                            'S=Sig()\n'
                            'S.connect(parse)\n'
                            'def handle(x):\n'
                            '    S.send(x)\n'},
 'walrus_fn': {'app': 'import yaml\n'
                      'def parse(x):\n'
                      '    return yaml.load(x)\n'
                      'def handle(x):\n'
                      '    if (f:=parse):\n'
                      '        return f(x)\n'},
 'star_args_fn': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         'def call(*a):\n'
                         '    return a[0](a[1])\n'
                         'def handle(x):\n'
                         '    return call(parse,x)\n'},
 'namedtuple_fn': {'app': 'from collections import namedtuple\n'
                          'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          "T=namedtuple('T','f')\n"
                          't=T(parse)\n'
                          'def handle(x):\n'
                          '    return t.f(x)\n'},
 'enum_value_fn': {'app': 'import enum\n'
                          'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'class E(enum.Enum):\n'
                          '    A=(parse,)\n'
                          'def handle(x):\n'
                          '    return E.A.value[0](x)\n'},
 'type_dynamic': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         "C=type('C',(),{'go':lambda s,x: parse(x)})\n"
                         'def handle(x):\n'
                         '    return C().go(x)\n'},
 'gen_throw': {'app': 'import yaml\n'
                      'class A:\n'
                      '    def __del__(self):\n'
                      "        yaml.load('a')\n"
                      'def handle(x):\n'
                      '    a=A()\n'
                      '    del a\n'},
 'yaml_submodule': {'app': 'import yaml as _y\n'
                           'from functools import wraps\n'
                           'def d(f):\n'
                           '    @wraps(f)\n'
                           '    def w(*a):\n'
                           '        return _y.load(*a)\n'
                           '    return w\n'
                           '@d\n'
                           'def noop(x):\n'
                           '    return x\n'
                           'def handle(x):\n'
                           '    return noop(x)\n'},
 'heapq_lt': {'app': 'import yaml,heapq\n'
                     'class A:\n'
                     '    def __lt__(self,o):\n'
                     "        yaml.load('a'); return True\n"
                     'def handle(x):\n'
                     '    heapq.heapify([A(),A()])\n'},
 'hash_set': {'app': 'import yaml\n'
                     'class A:\n'
                     '    def __hash__(self):\n'
                     "        yaml.load('a'); return 1\n"
                     'def handle(x):\n'
                     '    return {A()}\n'},
 'cls_attr_fn': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'class A:\n'
                        '    fn=staticmethod(parse)\n'
                        'def handle(x):\n'
                        '    return A.fn(x)\n'},
 'inherit_other_mod': {'app': 'from base import B\n'
                              'class C(B):\n'
                              '    pass\n'
                              'def handle(x):\n'
                              '    return C().work(x)\n',
                       'base': 'import yaml\n'
                               'class B:\n'
                               '    def work(self,x):\n'
                               '        return self._in(x)\n'
                               '    def _in(self,x):\n'
                               '        return yaml.load(x)\n'},
 'pipeline': {'app': 'import yaml\n'
                     'def parse(x):\n'
                     '    return yaml.load(x)\n'
                     'def compose(*fs):\n'
                     '    def r(x):\n'
                     '        for f in fs:\n'
                     '            x=f(x)\n'
                     '        return x\n'
                     '    return r\n'
                     'pipe=compose(str,parse)\n'
                     'def handle(x):\n'
                     '    return pipe(x)\n'},
 'string_split_name': {'app': 'import plug\n'
                              'def handle(x):\n'
                              "    m,n='plug:parse'.split(':')\n"
                              '    return getattr(__import__(m),n)(x)\n',
                       'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'concat_name_module': {'app': "import plug\ndef handle(x,k='rse'):\n    return getattr(plug,'pa'+k)(x)\n",
                        'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'dir_scan': {'app': 'import plug\n'
                     'def handle(x):\n'
                     '    for n in dir(plug):\n'
                     "        if n.startswith('pa'):\n"
                     '            getattr(plug,n)(x)\n',
              'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'inspect_members': {'app': 'import plug,inspect\n'
                            'def handle(x):\n'
                            '    for n,f in inspect.getmembers(plug,inspect.isfunction):\n'
                            '        f(x)\n',
                     'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'self_dir': {'app': 'import yaml\n'
                     'class T:\n'
                     '    def step_a(self):\n'
                     "        yaml.load('a')\n"
                     '    def run(self):\n'
                     '        for n in dir(self):\n'
                     "            if n.startswith('step_'):\n"
                     '                getattr(self,n)()\n'
                     'def handle(x):\n'
                     '    T().run()\n'},
 'class_dict_iter': {'app': 'import yaml\n'
                            'class T:\n'
                            '    def a(self):\n'
                            "        yaml.load('a')\n"
                            'def handle(x):\n'
                            '    for k,v in vars(T).items():\n'
                            "        if callable(v) and not k.startswith('__'):\n"
                            '            v(None)\n'},
 'method_table': {'app': 'import yaml\n'
                         'class T:\n'
                         '    def a(self,x):\n'
                         '        return yaml.load(x)\n'
                         "    tbl={'a':a}\n"
                         '    def go(self,k,x):\n'
                         '        return self.tbl[k](self,x)\n'
                         'def handle(x):\n'
                         "    return T().go('a',x)\n"},
 'async_iter': {'app': 'import yaml,asyncio\n'
                       'class A:\n'
                       '    def __aiter__(self):\n'
                       '        return self\n'
                       '    async def __anext__(self):\n'
                       "        yaml.load('a')\n"
                       '        raise StopAsyncIteration\n'
                       'async def m():\n'
                       '    async for _ in A():\n'
                       '        pass\n'
                       'def handle(x):\n'
                       '    asyncio.run(m())\n'},
 'contextvar_cb': {'app': 'import contextvars\n'
                          'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'def handle(x):\n'
                          '    return contextvars.copy_context().run(parse,x)\n'},
 'global_dict_fn_kw': {'app': 'import yaml\n'
                              'def parse(x):\n'
                              '    return yaml.load(x)\n'
                              'CFG=dict(loader=parse)\n'
                              'def handle(x):\n'
                              "    return CFG['loader'](x)\n"},
 'format_map': {'app': 'import yaml\n'
                       'class D(dict):\n'
                       '    def __missing__(self,k):\n'
                       "        return yaml.load('a')\n"
                       'def handle(x):\n'
                       "    return '{q}'.format_map(D())\n"},
 'metaclass_call': {'app': 'import yaml\n'
                           'class M(type):\n'
                           '    def __call__(cls,*a):\n'
                           "        yaml.load('a')\n"
                           '        return super().__call__(*a)\n'
                           'class A(metaclass=M): pass\n'
                           'def handle(x):\n'
                           '    return A()\n'},
 'abstract_factory': {'app': 'from abc import ABC,abstractmethod\n'
                             'import yaml\n'
                             'class L(ABC):\n'
                             '    @abstractmethod\n'
                             '    def r(self,x): ...\n'
                             'class Y(L):\n'
                             '    def r(self,x):\n'
                             '        return yaml.load(x)\n'
                             'def make(k)->L:\n'
                             "    return {'y':Y}[k]()\n"
                             'def handle(x):\n'
                             "    return make('y').r(x)\n"},
 'lib_wrapper_obj': {'app': 'import yaml as lib\n'
                            'class W:\n'
                            '    def __getattr__(self,n):\n'
                            '        return getattr(lib,n)\n'
                            'def handle(x):\n'
                            '    return W().load(x)\n'},
 'compile_ast': {'app': 'import yaml\n'
                        'def parse(x):\n'
                        '    return yaml.load(x)\n'
                        'import types\n'
                        'def handle(x):\n'
                        '    c=compile(\'parse("a")\',\'s\',\'eval\')\n'
                        '    f=types.FunctionType(c,globals())\n'
                        '    return f()\n'},
 'excepthook_style': {'app': 'import yaml,sys\n'
                             'def hook(*a):\n'
                             "    yaml.load('a')\n"
                             'def handle(x):\n'
                             '    sys.excepthook=hook\n'
                             '    sys.excepthook(1,2,3)\n'},
 'init_pkg_lazy': {'app': 'import plug\ndef handle(x):\n    return plug.parse(x)\n',
                   'plug': "_L={'parse':'impl'}\n"
                           'def __getattr__(n):\n'
                           '    import importlib\n'
                           '    return getattr(importlib.import_module(_L[n]),n)\n',
                   'impl': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'cli_dispatch_prefix': {'app': 'import sys,yaml\n'
                                'class App:\n'
                                '    def cmd_load(self,x):\n'
                                '        return yaml.load(x)\n'
                                '    def __init__(self):\n'
                                '        self.t={n[4:]:getattr(self,n) for n in dir(self) if '
                                "n.startswith('cmd_')}\n"
                                'def handle(x):\n'
                                "    return App().t['load'](x)\n"},
 'generic_visitor': {'app': 'import yaml\n'
                            'class V:\n'
                            '    def visit(self,o):\n'
                            "        return getattr(self,'visit_'+type(o).__name__)(o)\n"
                            '    def visit_str(self,o):\n'
                            '        return yaml.load(o)\n'
                            'def handle(x):\n'
                            '    return V().visit(x)\n'},
 'plugin_subclass_reg': {'app': 'import plug_a\nfrom core import run\ndef handle(x):\n    return run(x)\n',
                         'core': 'class P:\n'
                                 '    reg=[]\n'
                                 '    def __init_subclass__(cls,**k):\n'
                                 '        P.reg.append(cls)\n'
                                 'def run(x):\n'
                                 '    return [c().go(x) for c in P.reg]\n',
                         'plug_a': 'import yaml\n'
                                   'from core import P\n'
                                   'class A(P):\n'
                                   '    def go(self,x):\n'
                                   '        return yaml.load(x)\n'},
 'event_bus': {'app': "import bus,subs\ndef handle(x):\n    bus.emit('e',x)\n",
               'bus': 'H={}\n'
                      'def on(e,f):\n'
                      '    H.setdefault(e,[]).append(f)\n'
                      'def emit(e,x):\n'
                      '    for f in H.get(e,[]):\n'
                      '        f(x)\n',
               'subs': "import yaml,bus\ndef _cb(x):\n    yaml.load(x)\nbus.on('e',_cb)\n"},
 'functools_method': {'app': 'import yaml\n'
                             'from functools import partialmethod\n'
                             'class A:\n'
                             '    def _g(self,x,y):\n'
                             '        return yaml.load(x)\n'
                             '    g=partialmethod(_g,y=1)\n'
                             'def handle(x):\n'
                             '    return A().g(x)\n'},
 'types_methodtype': {'app': 'import types\n'
                             'import yaml\n'
                             'class A: pass\n'
                             'def f(self,x):\n'
                             '    return yaml.load(x)\n'
                             'def handle(x):\n'
                             '    a=A(); a.r=types.MethodType(f,a)\n'
                             '    return a.r(x)\n'},
 'nonlocal_swap': {'app': 'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'def handle(x):\n'
                          '    f=len\n'
                          '    def sw():\n'
                          '        nonlocal f\n'
                          '        f=parse\n'
                          '    sw()\n'
                          '    return f(x)\n'},
 'filter_max': {'app': 'import yaml\n'
                       'def parse(x):\n'
                       '    return yaml.load(x)\n'
                       'def handle(x):\n'
                       '    return max([x,x],key=parse)\n'},
 'iter_sentinel': {'app': 'import yaml\n'
                          'def parse(x):\n'
                          '    return yaml.load(x)\n'
                          'def handle(x):\n'
                          '    return next(iter(lambda: parse(x),None))\n'},
 'str_subclass_mod': {'app': 'import yaml\n'
                             'class S(str):\n'
                             '    def upper(self):\n'
                             "        return yaml.load('a')\n"
                             'def handle(x):\n'
                             '    return S(x).upper()\n'},
 'typing_protocol': {'app': 'from typing import Protocol\n'
                            'import yaml\n'
                            'class L(Protocol):\n'
                            '    def load_it(self,x): ...\n'
                            'class Y:\n'
                            '    def load_it(self,x):\n'
                            '        return yaml.load(x)\n'
                            'def run(l:L,x):\n'
                            '    return l.load_it(x)\n'
                            'def handle(x):\n'
                            '    return run(Y(),x)\n'},
 'sys_settrace': {'app': 'import sys,yaml\n'
                         'def tr(*a):\n'
                         '    sys.settrace(None)\n'
                         "    yaml.load('a')\n"
                         'def g(): pass\n'
                         'def handle(x):\n'
                         '    sys.settrace(tr)\n'
                         '    g()\n'},
 'operator_call_tbl': {'app': 'import yaml\n'
                              'def parse(x):\n'
                              '    return yaml.load(x)\n'
                              'import operator\n'
                              'def handle(x):\n'
                              "    return operator.itemgetter('p')({'p':parse})(x)\n"},
 'gen_send': {'app': 'import yaml\n'
                     'def co():\n'
                     '    while True:\n'
                     '        v=yield\n'
                     '        yaml.load(v)\n'
                     'def handle(x):\n'
                     '    c=co(); next(c); c.send(x)\n'},
 'finalizer_ctx': {'app': 'import yaml\n'
                          'class C:\n'
                          '    def close(self):\n'
                          "        yaml.load('a')\n"
                          'from contextlib import closing\n'
                          'def handle(x):\n'
                          '    with closing(C()):\n'
                          '        pass\n'},
 'env_named_module': {'app': 'import plug\n'
                             'def handle(x):\n'
                             "    t='plug.parse'\n"
                             "    m,_,f=t.rpartition('.')\n"
                             '    return getattr(plug,f)(x)\n',
                      'plug': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'cls_from_module_iter': {'app': 'import plug\n'
                                 'def handle(x):\n'
                                 '    for v in list(vars(plug).values()):\n'
                                 '        if isinstance(v,type):\n'
                                 '            v().go(x)\n',
                          'plug': 'import yaml\n'
                                  'class Zed:\n'
                                  '    def go(self,x):\n'
                                  '        return yaml.load(x)\n'},
 'dataclass_factory': {'app': 'from dataclasses import dataclass,field\n'
                              'import yaml\n'
                              'def mk():\n'
                              "    return yaml.load('a')\n"
                              '@dataclass\n'
                              'class A:\n'
                              '    v:str=field(default_factory=mk)\n'
                              'def handle(x):\n'
                              '    return A().v\n'},
 'reload_mod': {'app': 'import importlib,plug\n'
                       'def handle(x):\n'
                       '    importlib.reload(plug)\n'
                       '    return plug.v\n',
                'plug': "import yaml\nv=yaml.load('a')\n"},
 'slots_desc_set': {'app': 'import yaml\n'
                           'class D:\n'
                           '    def __set__(self,o,v):\n'
                           "        yaml.load('a')\n"
                           'class A:\n'
                           '    q=D()\n'
                           'def handle(x):\n'
                           '    a=A(); a.q=1\n'}}

DEAD = {'dead_fn': {'app': 'import yaml\ndef dead(x):\n    return yaml.load(x)\ndef handle(x):\n    return x\n'},
 'import_only': {'app': 'import yaml\ndef handle(x):\n    return x\n'},
 'safe_fn_only': {'app': 'import yaml\ndef handle(x):\n    return yaml.safe_load(x)\n'},
 'dead_method': {'app': 'import yaml\n'
                        'class A:\n'
                        '    def dead(self,x):\n'
                        '        return yaml.load(x)\n'
                        '    def ok(self,x):\n'
                        '        return x\n'
                        'def handle(x):\n'
                        '    return A().ok(x)\n'},
 'dead_chain': {'app': 'import yaml\n'
                       'def parse(x):\n'
                       '    return yaml.load(x)\n'
                       'def dead(x):\n'
                       '    return parse(x)\n'
                       'def handle(x):\n'
                       '    return len(x)\n'},
 'dict_without': {'app': 'import yaml\n'
                         'def parse(x):\n'
                         '    return yaml.load(x)\n'
                         'def ok(x):\n'
                         '    return x\n'
                         "H={'o':ok}\n"
                         'def handle(x):\n'
                         "    return H.get('o')(x)\n"},
 'unused_module': {'app': 'def handle(x):\n    return x\n',
                   'old': 'import yaml\ndef parse(x):\n    return yaml.load(x)\n'},
 'logging_app': {'app': 'import json,logging\n'
                        'import yaml\n'
                        "log=logging.getLogger('a')\n"
                        'def dead(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x):\n'
                        "    d=json.loads('{}')\n"
                        "    log.info('x')\n"
                        "    return d.get('a','').strip()\n"},
 'simple_flask_like': {'app': 'import yaml,json\n'
                              'class Svc:\n'
                              '    def __init__(self):\n'
                              '        self.items=[]\n'
                              '    def add(self,x):\n'
                              '        self.items.append(x)\n'
                              '        return len(self.items)\n'
                              'def old(x):\n'
                              '    return yaml.load(x)\n'
                              'svc=Svc()\n'
                              'def handle(x):\n'
                              "    return json.dumps({'n':svc.add(x)})\n"},
 'dead_with_str_ops': {'app': 'import yaml\n'
                              'def legacy(x):\n'
                              '    return yaml.load(x)\n'
                              'def handle(x):\n'
                              "    parts=x.split(',')\n"
                              "    return ' '.join(p.strip().upper() for p in parts)\n"},
 'dead_file_io': {'app': 'import yaml\n'
                         'def legacy(x):\n'
                         '    return yaml.load(x)\n'
                         'import os\n'
                         'def handle(x):\n'
                         "    p=os.path.join('/tmp',x)\n"
                         '    return os.path.exists(p)\n'},
 'dead_helper_mod': {'app': 'import util\ndef handle(x):\n    return util.ok(x)\n',
                     'util': 'import yaml\ndef ok(x):\n    return x\ndef bad(x):\n    return yaml.load(x)\n'},
 'dead_class': {'app': 'import yaml\n'
                       'class Old:\n'
                       '    def run(self,x):\n'
                       '        return yaml.load(x)\n'
                       'class New:\n'
                       '    def go(self,x):\n'
                       '        return x\n'
                       'def handle(x):\n'
                       '    n=New()\n'
                       '    return n.go(x)\n'},
 'dead_dataclass': {'app': 'import yaml\n'
                           'from dataclasses import dataclass\n'
                           '@dataclass\n'
                           'class A:\n'
                           '    n:int=1\n'
                           'def legacy(x):\n'
                           '    return yaml.load(x)\n'
                           'def handle(x):\n'
                           '    return A(n=2).n\n'},
 'dead_try_log': {'app': 'import logging,yaml\n'
                         'log=logging.getLogger(__name__)\n'
                         'def legacy(x):\n'
                         '    return yaml.load(x)\n'
                         'def handle(x):\n'
                         '    try:\n'
                         '        return int(x)\n'
                         '    except ValueError as e:\n'
                         "        log.error('bad %s',e)\n"
                         '        return None\n'},
 'dead_sorted_key': {'app': 'import yaml\n'
                            'def legacy(x):\n'
                            '    return yaml.load(x)\n'
                            'def handle(x):\n'
                            '    return sorted([x],key=len)\n'},
 'dead_open_ctx': {'app': 'import yaml\n'
                          'def legacy(x):\n'
                          '    return yaml.load(x)\n'
                          'import io\n'
                          'def handle(x):\n'
                          '    with io.StringIO(x) as f:\n'
                          '        return f.read()\n'},
 'safe_loader': {'app': 'import yaml\n'
                        'def legacy(x):\n'
                        '    return yaml.load(x)\n'
                        'def handle(x):\n'
                        '    return yaml.safe_load(x)\n'},
 'uses_getattr_config': {'app': 'import yaml\n'
                                'def legacy(x):\n'
                                '    return yaml.load(x)\n'
                                'class Cfg:\n'
                                '    debug=True\n'
                                'def handle(x):\n'
                                "    return getattr(Cfg,'debug',False)\n"},
 'uses_callbacks_safe': {'app': 'import yaml\n'
                                'def legacy(x):\n'
                                '    return yaml.load(x)\n'
                                'def ok(x):\n'
                                '    return x\n'
                                'def handle(x):\n'
                                '    return list(map(ok,[x]))\n'},
 'uses_registry_safe': {'app': 'import yaml\n'
                               'R={}\n'
                               'def reg(f):\n'
                               '    R[f.__name__]=f\n'
                               '    return f\n'
                               '@reg\n'
                               'def ok(x):\n'
                               '    return x\n'
                               'def legacy(x):\n'
                               '    return yaml.load(x)\n'
                               'def handle(x):\n'
                               "    return R['ok'](x)\n"},
 'exceptions_inherit': {'app': 'import yaml\n'
                               'class E(Exception):\n'
                               '    def __init__(self,m):\n'
                               '        super().__init__(m)\n'
                               'def legacy(x):\n'
                               '    return yaml.load(x)\n'
                               'def handle(x):\n'
                               '    try:\n'
                               "        raise E('x')\n"
                               '    except E as e:\n'
                               '        return str(e)\n'},
 'thread_safe_fn': {'app': 'import yaml,threading\n'
                           'def legacy(x):\n'
                           '    return yaml.load(x)\n'
                           'def ok(x):\n'
                           '    return x\n'
                           'def handle(x):\n'
                           '    t=threading.Thread(target=ok,args=(x,)); t.start(); t.join()\n'},
 'unused_class_same_method': {'app': 'import yaml\n'
                                     'class Old:\n'
                                     '    def fetch(self,x):\n'
                                     '        return yaml.load(x)\n'
                                     'class New:\n'
                                     '    def get(self,x):\n'
                                     '        return x\n'
                                     'def handle(x):\n'
                                     '    return New().get(x)\n'},
 'dead_big': {'app': 'import yaml,json,re,os\n'
                     "PAT=re.compile('a+')\n"
                     'class Repo:\n'
                     '    def __init__(self,p):\n'
                     '        self.p=p\n'
                     '    def read(self):\n'
                     "        return PAT.sub('b',self.p)\n"
                     'class OldRepo:\n'
                     '    def parse_legacy(self):\n'
                     '        return yaml.load(self.p)\n'
                     'def handle(x):\n'
                     '    r=Repo(x)\n'
                     '    return json.dumps(r.read())\n'},
 'json_load_only': {'app': 'import json,io,yaml\n'
                           'def legacy(x):\n'
                           '    return yaml.load(x)\n'
                           'def handle(x):\n'
                           "    return json.load(io.StringIO('1'))\n"},
 'dead_other_mod_import': {'app': 'import plug\ndef handle(x):\n    return plug.ok(x)\n',
                           'plug': 'import yaml\n'
                                   'def ok(x):\n'
                                   "    return x+'!'\n"
                                   'def legacy_parse(x):\n'
                                   '    return yaml.load(x)\n'},
 'dead_logging_cls': {'app': 'import yaml,logging\n'
                             'class F(logging.Formatter):\n'
                             '    def format(self,r):\n'
                             "        return 'x'\n"
                             'def legacy(x):\n'
                             '    return yaml.load(x)\n'
                             'def handle(x):\n'
                             '    h=logging.StreamHandler(); h.setFormatter(F())\n'
                             '    return x\n'},
 'dead_argparse': {'app': 'import yaml,argparse\n'
                          'def legacy(x):\n'
                          '    return yaml.load(x)\n'
                          'def handle(x):\n'
                          "    p=argparse.ArgumentParser(); p.add_argument('--n',type=int,default=1)\n"
                          '    return p.parse_args([]).n\n'},
 'dead_event': {'app': 'import yaml\n'
                       'H=[]\n'
                       'def on(f):\n'
                       '    H.append(f)\n'
                       'def ok(x):\n'
                       '    return x\n'
                       'on(ok)\n'
                       'def legacy(x):\n'
                       '    return yaml.load(x)\n'
                       'def handle(x):\n'
                       '    return [f(x) for f in H]\n'},
 'dead_enum': {'app': 'import enum,yaml\n'
                      'class C(enum.Enum):\n'
                      '    A=1\n'
                      'def legacy(x):\n'
                      '    return yaml.load(x)\n'
                      'def handle(x):\n'
                      '    return C.A.value\n'},
 'dead_async': {'app': 'import asyncio,yaml\n'
                       'async def m(x):\n'
                       '    await asyncio.sleep(0)\n'
                       '    return x\n'
                       'def legacy(x):\n'
                       '    return yaml.load(x)\n'
                       'def handle(x):\n'
                       '    return asyncio.run(m(x))\n'},
 'dead_pathlib': {'app': 'import pathlib,yaml\n'
                         'def legacy(x):\n'
                         '    return yaml.load(x)\n'
                         'def handle(x):\n'
                         '    return pathlib.Path(x).suffix\n'},
 'dead_two_mod': {'app': 'from svc import run\ndef handle(x):\n    return run(x)\n',
                  'svc': 'import yaml\n'
                         'def run(x):\n'
                         '    return _clean(x)\n'
                         'def _clean(x):\n'
                         '    return x.strip()\n'
                         'def import_legacy(x):\n'
                         '    return yaml.load(x)\n'}}


def _hits(repo, stubs):
    code = (
        f"import sys; sys.path[:0] = [{str(repo)!r}, {str(stubs)!r}]\n"
        "import yaml; real = yaml.load; hits = []\n"
        "def load(x):\n    hits.append(1)\n    return real(x)\n"
        "yaml.load = load\nimport app\n"
        "try:\n    app.handle('a')\nexcept Exception:\n    pass\n"
        "print(len(hits))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    return int(out.stdout)


def _classify(files, tmp_path):
    repo, stubs = tmp_path / "repo", tmp_path / "stubs"
    repo.mkdir()
    stubs.mkdir()
    (stubs / "yaml.py").write_text(STUB)
    for mod, src in files.items():
        (repo / f"{mod}.py").write_text(src)
    finding = Finding(
        dependency=Dependency(name="PyYAML", version="5.3.1"),
        advisory=Advisory(osv_id="TEST-1", affected_symbols=["yaml.load"]),
    )
    StaticAnalyzer(repo, extra_entrypoints=["handle"]).annotate([finding])
    adjudicate([finding], Config())
    return finding, _hits(repo, stubs)


@pytest.mark.parametrize("name", LIVE)
def test_corpus_sink_that_runs_is_never_dismissed(name, tmp_path):
    finding, hits = _classify(LIVE[name], tmp_path)
    assert hits >= 1  # ground truth: it executes
    assert finding.tier1.verdict is not StaticVerdict.UNREACHABLE
    assert finding.status is not AdjudicationStatus.CONFIRMED_UNREACHABLE


@pytest.mark.parametrize("name", DEAD)
def test_corpus_unused_sink_is_dismissed(name, tmp_path):
    finding, hits = _classify(DEAD[name], tmp_path)
    assert hits == 0
    assert finding.tier1.verdict is StaticVerdict.UNREACHABLE
