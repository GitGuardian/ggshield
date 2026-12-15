### Fixed

- ggshield now reports a configuration file that it cannot load, such as a `.gitguardian.yaml` file with an undefined alias, several YAML documents or a control character, with the "is not a valid YAML file" error, as it does for a syntax error. Before, it crashed with a Python traceback.
