# Help make Trillion better

Thank you for looking. The quickest way to help is to tell us where you got stuck: open an issue with what you typed, what
you saw, and which computer you use.

## Change something

1. Fork the repository and make your change on a branch.
2. Run the checks:

   ```sh
   cargo test --locked --workspace
   ```

   Some tests need a Mac and some need Linux. Say which one you used.
3. Open a pull request that says what changes for the person who uses it.

We take your change into the copy we build from, with your name kept, and it comes back here with the next update. GitHub
then shows your pull request as closed, not merged.

## What we look for

- **Plain names.** Everybody who reads a name should point at the same thing. When no single word does that, use a sentence.
- **A refusal says why.** Every error keeps the place and the reason it came from. The build stops if one doesn't.
- **Nothing private.** Use made-up people and `/Users/example` in samples and tests.
- **The library picks nothing for its caller:** no database, account, company or folder.

## Licence

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in Trillion, as defined in the
Apache License 2.0, is licensed under that licence, without any additional terms or conditions.
