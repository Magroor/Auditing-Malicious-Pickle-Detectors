# Environment of the checks on the pinned libraries (note written 8 December 2026, 21:35 UTC, revised 9 December 2026, 19:44 UTC)

Written after the virtual environment `venv_pinned_2026-12-07` was built and after the self-tests and the
pooled check ran in it, and before the run of rules 9 and 10 (`wfauc_check3.py`). It records where the
environment departs from the section Environment of `CHECK_RULES_pinned_2026-12-07.md`, which stays as
written. `wfauc_check3.py` pins the SHA-256 of this note and records it in its report.

1. **How the packages were installed.** pip 21.2.3 and setuptools 57.4.0 are the wheels bundled with Python
   3.10.0, which venv installed through ensurepip without a package index, as their versions and the creation
   of their folders at 19:29:23 and 19:29:24 UTC, seconds after pyvenv.cfg, show. The other 11 packages were
   installed by pip, each named in an install command. All 13 are wheels and none records a direct URL (the
   report lists the wheel tags). The install commands are not recorded and no pip configuration file names an
   index, so the index that served the 11 is not recorded either. Python 3.10.0 with pip 21.2.3 and setuptools
   57.4.0 formed the environment on 7 Dec at 19:29 UTC, and numpy 2.1.3, scipy 1.15.3, scikit-learn 1.6.1 and
   catboost 1.2.10 followed at 19:29 to 19:30 UTC.
2. **Seven dependencies at the earlier versions.** scikit-learn could not be imported without joblib and
   threadpoolctl, and catboost not without six, pandas, python-dateutil and pytz. tzdata, a declared
   requirement of pandas, came with them. So joblib 1.5.2, threadpoolctl 3.6.0, six 1.17.0, pandas 2.3.2,
   python-dateutil 2.9.0.post0, pytz 2025.2 and tzdata 2025.2 were installed on 8 Dec at 19:42 to 19:43 UTC.
   These are the versions of the earlier check environment (Python 3.10.0 with its user site), not the
   versions that pip would resolve. This departs from "the other dependencies that pip resolves for these
   versions".
3. **Three requirements not installed.** catboost 1.2.10 declares graphviz, matplotlib and plotly, and none of
   them is installed. catboost imports them only inside its plotting functions. The SP-CB fit and
   `predict_proba` import none of them, and scikit-learn 1.6.1 does not require them. `wfauc_check3.py` lists
   every unmet requirement and fails if the list differs from these three.
4. **Two empty files.** `numpy-2.1.3-cp310-cp310-win_amd64.whl` and `scipy-1.15.3-cp310-cp310-win_amd64.whl`
   lie in the site-packages folder with 0 bytes each. The RECORD of numpy 2.1.3 lists the first and the RECORD
   of scipy 1.15.3 the second, each with 0 bytes and the SHA-256 of empty content, values that pip 21.2.3
   copies from the RECORD inside the wheel. Each file was created in the same second as its package folder,
   so pip installed both from the two wheels. They are not packages and nothing imports them.
5. **Time of the rules.** `CHECK_RULES_pinned_2026-12-07.md` was last saved on 7 Dec at 19:29:03 UTC by its
   file time, before the environment was formed at 19:29:21 UTC. Its header gives 19:35 UTC.
6. **No rule changes.** No pass rule, tolerance or detector changes, and rule 11 stands.
