# NotSliver Development Environment
{pkgs ? import <nixpkgs> {}}:
let
  python = pkgs.python312;
  pythonPkgs = python.pkgs;
in
pkgs.mkShell {
  packages = with pkgs; [
    python
    pythonPkgs.pip
    pythonPkgs.virtualenv

    # Python packages available in nixpkgs
    pythonPkgs.flask
    pythonPkgs.flask-cors
    pythonPkgs.pyyaml

    # Build deps for grpcio (sliver-py dependency)
    gcc
    gnumake
    openssl
    pkg-config

    # Runtime deps for grpcio native extension
    stdenv.cc.cc.lib
    zlib

    # Dev tools
    git
  ];

  # Make libstdc++ and zlib available to pip-installed native extensions
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [
    pkgs.stdenv.cc.cc.lib
    pkgs.zlib
  ];

  shellHook = ''
    # Recreate the venv when its interpreter is missing or has changed.
    if [ ! -x .venv/bin/python ] || [ "$(.venv/bin/python -c 'import sys; print(sys.base_prefix)')" != "${python}" ]; then
      echo "Creating virtualenv for sliver-py..."
      rm -rf .venv
      python -m venv .venv --system-site-packages
      source .venv/bin/activate
      pip install --quiet sliver-py pyyaml
    else
      source .venv/bin/activate
    fi

    echo ""
    echo "NotSliver Development Environment"
    echo "=================================="
    echo "Python: $(python --version)"
    echo ""
    echo "Start: python -m src.main"
    echo "Start with config: python -m src.main -c /path/to/operator.cfg"
    echo ""
  '';
}
