# Contributing

Thank you for helping to improve Recon Harness. This file explains how a change
gets accepted, and it contains the terms that apply to every contribution.

## Start with an issue

- **Bug:** open an issue that says what you expected and what happened instead.
  Add the command you ran and the files written to `output/`. Remove anything
  sensitive from them first, because they describe the target you scanned.
- **New feature or changed behavior:** open an issue first and wait for a reply
  before you write code. That saves you work on a change that will not be merged.
- **Security problem in the harness:** do not open a public issue. Follow
  [SECURITY.md](SECURITY.md).

## What is accepted

- Bug fixes and focused improvements that fit the design described in the README.
- One change per pull request. A change that is unrelated to the issue belongs
  in its own pull request.

The harness is read-only by design. A pull request that lets it send a request
with a method other than `GET`, `HEAD` or `OPTIONS` will not be merged.

Test the harness only against a target you own or have permission to test.

## Submitting a pull request

1. Fork the repository and create a branch for your change.
2. Make the change. Add or update a test for any change in behavior, and update
   the README if a command-line option changes.
3. Run the tests. They have to pass:

   ```bash
   cargo test
   ```

4. Open a pull request. Describe what changed and why, link the issue, and say
   how you tested the change.
5. Tick the box in the description of the pull request that says you agree to
   the contributor terms below. An automatic check fails until it is ticked, and
   nothing is merged without it.
6. Answer questions and requests for changes during review. Each merged pull
   request becomes one commit on `master`.

## Contributor terms

The following terms apply to everything you submit to this project, including
code, documentation and tests (together, "your contribution"). They are a
contract between you and the project owner, so read them before you contribute.

In these terms, "the project owner" means the copyright holder named in the
LICENSE file at the time you submit your contribution.

1. **You have the right to contribute it.** Your contribution is your own
   original work, or you have the right to submit it under these terms. It is
   not work that an employer or client owns unless they have given you
   permission, and it does not contain material you have no right to share.

2. **You transfer your contribution to the project owner.** You assign to the
   project owner all right, title and interest in your contribution, worldwide,
   for the full term of those rights. If any of those rights cannot be assigned
   or the assignment does not take effect, you grant the project owner an
   exclusive, perpetual, irrevocable, worldwide, royalty-free license to them
   instead. To the extent the law allows, you waive your moral rights in your
   contribution, and you agree not to assert them against the project owner or
   anyone the project owner has allowed to use it.

3. **You grant a patent license.** If your contribution is covered by a patent
   you have the right to license, you grant the project owner a perpetual,
   irrevocable, worldwide, royalty-free license to that patent.

4. **You may keep using your contribution.** The project owner grants you a
   perpetual, worldwide, royalty-free license to use, modify and distribute
   your contribution.

5. **You give no warranty.** You provide your contribution "as is", without
   warranty of any kind. The project owner does not have to include it in the
   project.

6. **The project owner decides how it is used.** The project owner may use,
   license, sublicense and commercialize your contribution, alone or as part of
   this project, under any terms. That includes terms that charge a fee or do
   not publish source code. You are not owed payment or anything else for that.

## License

Recon Harness is released under the [MIT License](LICENSE). Your contribution
becomes part of it when it is merged.
