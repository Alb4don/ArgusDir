
<img width="1000" height="390" alt="Argusfront" src="https://github.com/user-attachments/assets/2a2b79a6-8e5d-45bd-bac1-a0cbb4dc1e81" />


### `Install`

- Python 3.9 or newer is recommended. Python 3.8 still works, but the `cryptography` package has announced the end of its support.


        pip install requirements.txt
  

### `Use`

      argusdir scan -u https://example.com -o findings.json
      argusdir console -u https://example.com
      argusdir triage -f findings.json
      argusdir diff before.json after.json

- Run any command with `-h` for the full list.


### `Methodology`

1. Before a response counts, ArgusDir requests two random paths in the same directory with the same shape (plain, dotfile, `.ht*`, or the same extension).
2. A response that matches them is suppressed. Suppressed responses are counted and listed in the `report` format and with `suppressed` in the console.
3. Known file types are checked by content: Git metadata, `.env`, keys, database exports, archives, source backups, diagnostic pages and others.
4. Each finding gets one of these labels.

          | Label | Meaning |
          |---|---|
          | confirmed | The content matches the file type, or you confirmed it |
          | probable | It differs from random paths, but no content check applies |
          | unverified | Access is restricted, it redirects or fails, or many paths return the same response |
          | contradicted | The content does not match the name, such as HTML served for `.env` |

- Argus reads at most 1 MiB of each response by default. For `.env` files it stores variable names and never the values.

- Results are kept in an encrypted SQLite database at `~/.argusdir/store.db`.

- Paths are remembered per engagement, or per host when there is no engagement file. They are never used for another one.
- Strategy results are remembered per server stack and guide the requests spent on generated paths.
- Your judgement, given with `real` and `false` in the console, suppresses that response in later scans and trains a small logistic regression model. 

- The model starts after 10 examples of each kind. It can lower a label to `unverified`; it cannot hide a finding.
- Records are encrypted with AES-256-GCM and looked up through HMAC-SHA-256, so paths and engagement names are not readable in the file. 
- The number of records, their type and their approximate size remain visible. Restoring an older copy of the file is not detected.
- By default the key is in `store.db.key`, next to the database. 
- That does not protect against someone who can copy both files. For client work, use the passphrase:

          argusdir store protect

- Set `ARGUSDIR_PASSPHRASE` for unattended use. 
- `argusdir store status` checks integrity, `argusdir store forget NAME` removes one engagement, and `--no-cache` turns learning off. 
- On Windows, file access depends on the permissions of your user folder.
- Delete `~/.argusdir/learning.db` when you no longer need it.


### `Language model`

- `--llm` is optional and off by default. It needs `ARGUS_LLM_ENDPOINT`, `ARGUS_LLM_KEY` and `ARGUS_LLM_MODEL`, for a service compatible with the OpenAI chat format.
- Your question is sent after known paths and addresses are removed. Do not type client details into it.

### `Development`

          pip install ".[dev]"
          python -m pytest
          ruff check .

### `Disclaimer`

- Use this tool only on systems you own or have written permission to test. The author is not responsible for unauthorised use.
