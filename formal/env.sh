#!/usr/bin/env bash
export FORMAL_TOOLS="${FORMAL_TOOLS:-$HOME/formal_tools}"
export PATH="$FORMAL_TOOLS/bin:$PATH"
export MAUDE_LIB="$FORMAL_TOOLS/maude-inst"     # Maude looks here for its prelude
