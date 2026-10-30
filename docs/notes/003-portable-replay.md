# Portable replay dashboard

The hosted entry point `dashboard/replay.py` starts the regular Streamlit dashboard in replay mode. The samples contain scored flow summaries with source aliases. The hosted app has no broker, model training, dataset download, or writable database requirement.

The synthetic clip is rows 570 through 689 of the bundled stream. The CIC-IDS2017 clip starts 30 recorded flows before the first DDoS-labelled flow in the chronologically ordered Friday test partition and continues for 90 more. The real sample uses the held-out four-feature Isolation Forest scores and carries no ground-truth labels. These clips show the dashboard flow. See the evaluation report for performance across the entire held-out partition. [Evaluation results](../real_results.md)

To refresh both samples after rerunning the benchmark, run `python -m scripts.make_demo_replay`. The current synthetic file contains 120 scored records in 19823 bytes. The real file contains 120 scored records in 19927 bytes. [CIC-IDS2017 source and license](../real_data.md)

Create a Streamlit Community Cloud app using this GitHub repository, branch `main`, main file `dashboard/replay.py`, and Python 3.11 under Advanced settings. The root `requirements.txt` supplies dependencies. Leave Secrets empty. Play both recordings after deployment, then add the URL and the 20-second synthetic escalation GIF to the README. [Community Cloud deployment](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)

## Interview questions

1. Why keep prerecorded results separate from a live transport?
2. Where does per-session playback position live on a shared cloud deployment?
3. Why use source aliases when publishing an example from a recorded capture?
4. How do pause and restart affect the visible sliding-window metrics?
5. What can an illustrative clip teach you that a held-out confusion matrix cannot?
