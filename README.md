# Secret Scanner

This is a Python command line program that checks a file or folder for hardcoded passwords, API keys, tokens and private key headers. I included a few files with fake data in the samples folder so you can try it out.

## How to run it

Open a terminal in the project folder. You'll need Python 3.9 or newer. There's nothing else to install. On Windows, you can use `py` if `python` doesn't work.

To check one file, run

```text
python scanner.py samples/settings.txt --show
```

You should get three matches. The first one shows the password on line 3.

```text
samples/settings.txt:3 | Password | db_password = "DemoOnly!42"
```

To check the whole folder, run

```text
python scanner.py samples --show -v
```

This finds five matches in three files. Two of the matches are in the config subfolder. The `-v` option shows which files the program checks, including files with no matches. The `--show` option prints the matched text. Leave it off when scanning your own code so you don't print real passwords in the terminal.

You can replace the sample path with your own file or folder. Put quotes around paths with spaces. Run `python scanner.py --help` to see the options or `python -m unittest -v` to run the tests.

## How it works

The program reads each file one line at a time and uses regular expressions to look for patterns. Five of them are based on [regextokens](https://github.com/odomojuli/regextokens). They check for AWS access key IDs, Google API keys, GitHub tokens, SendGrid keys and Slack bot tokens. Each has a specific format. A classic GitHub token starts with `ghp_` followed by 36 letters or numbers.

The program also looks for private key headers and fields like `db_password`, `api_key` and `token` followed by an equals sign or colon and a value. It checks for at least four characters for passwords and eight for generic keys and tokens. The password in settings.txt gets flagged because the value is written directly in the file. In clean.txt the code gets it from an environment variable instead.

## Limitations

The scanner only checks the text. It can't tell if a key works, so even the fake values in the samples show up. It can miss short passwords, values split across lines and formats it doesn't recognize. It skips symbolic links and .git folders and prints a warning if it can't read a file as UTF-8 text.

## Video Demonstration

[Watch the demonstration](demo.mp4)

If the video doesn't play, click View raw to download it.
