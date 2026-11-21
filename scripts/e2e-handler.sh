#!/usr/bin/env bash
# Example stdio handler: answers each NDJSON request line with one response line.
while IFS= read -r line; do
  jq -c '{id, status: 200, headers: {"Content-Type": ["text/plain"]}, body: ("echo " + .method + " " + .path + " " + (.body // ""))}' <<< "$line"
done
