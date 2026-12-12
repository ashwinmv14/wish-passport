#!/bin/sh
# Delete every Watchtower benchmark folder (bench values are fake, but don't leave them around),
# then ~/projects and ~/code if they are empty (they were created for the bench).
set -eu
for d in "$HOME"/projects/watchtower-bench* "$HOME/code/watchtower-bench3" "$HOME/wish-passport-bench-outside"; do
  [ -e "$d" ] || continue
  rm -rf -- "$d" && echo "deleted ${d#$HOME/}"
done
for d in "$HOME/projects" "$HOME/code"; do
  if [ -d "$d" ] && [ -z "$(ls -A "$d")" ]; then rmdir "$d" && echo "removed empty ${d#$HOME/}"; fi
done
echo "Now: 1Password > Developer > Watchtower > Refresh under .env files: should list nothing."
