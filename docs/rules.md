# Rules, their source and their test

Every legal rule in Corvin, the article it comes from, and the test that
fails if the code stops following it. `tests/test_rule_table.py` keeps this
page complete: a rule or deadline without a row, or a row naming a test that
does not exist, fails the build.

This is decision support, not legal advice. Have a qualified person check
the rules against the official texts and your national law before real use.

## The laws

| Law | Applies from | Read in the official text |
|---|---|---|
| DORA, Regulation (EU) 2022/2554 | 17 January 2025 | The articles named here, 22 December 2026 |
| DORA classification, Delegated Regulation (EU) 2024/1772 | With DORA | Yes, 22 December 2026 |
| DORA time limits, Delegated Regulation (EU) 2025/301 | 12 March 2025 | Yes, 22 December 2026 |
| DORA report forms, Implementing Regulation (EU) 2025/302 | 12 March 2025 | Articles 1 to 7 and Annexes I and II, 23 December 2026 |
| NIS2, Directive (EU) 2022/2555 | 18 October 2024, through national law | The articles named here, 22 December 2026 |
| NIS2 limits for digital providers, Implementing Regulation (EU) 2024/2690 | 7 November 2024 | Articles 1 to 16, 2 January 2027 |
| Finland's Cybersecurity Act 124/2025 | 8 April 2025 | Yes, on Finlex, 18 December 2026; its amendments, 31 December 2026 |
| GDPR, Regulation (EU) 2016/679 | 25 May 2018 | The articles named here, 22 December 2026 |
| FCA Handbook SUP 15.18, made by FCA 2026/6 | 18 March 2027 | Yes, with the guidance FG26/3, 1 January 2027 |
| PRA Rulebook, Regulatory Reporting 25, made by PRA 2026/7 | 18 March 2027 | Yes, with the expectations in SS1/26, 1 January 2027 |
| Singapore, MAS Notices FSM-N03, FSM-N05, FSM-N13 and FSM-N21 | 10 May 2024; 6 November 2024 for digital payment token services (FSM-N13) | Yes, the one for banks with the circular MAS/TCRS/2025/08 and MAS's FAQ on 1 January 2027, the other three on 2 January 2027 |
| Singapore, Personal Data Protection Act 2012, Part 6A | 1 February 2021 | Yes, with the Notification of Data Breaches Regulations 2021 and the PDPC's guidelines of 29 April 2026, 1 January 2027 |

The official texts come from the EU Publications Office
(publications.europa.eu), since EUR-Lex refuses automated access. They are
the acts as first published. What has changed since is under
[When a law changes](#when-a-law-changes).

Where the European supervisors (the ESAs) have answered how a DORA rule is
read, the answer is linked next to the rule.

## When a law changes

Every rule file and every time limit says from which day it applies. A
change is added beside the old version, with its own start date, as soon as
it is known. It can be installed early and takes over on that day.

- **Classification rules:** a new file in `app/rules_engine/rules/` with the
  next `version` and its `applies_from`.
- **Time limits:** a new entry in `LIMITS` in `app/clocks/dora.py` or
  `gdpr.py`, or in the lists in `nis2.py`.
- **A mistake in Corvin's own version of a rule** is corrected with a new
  version that keeps the old start date, so it takes over at once.

Corvin does not look for changes itself. The **Rules** page shows what is
installed and asks a compliance user or an admin to compare it with the law
every three months. If the law changes first, a warning posted there shows on
every incident it affects until the new version is in.

| Rule | Source | Tests |
|---|---|---|
| No version applies before its law does | DORA Article 64, NIS2 Article 41(1), GDPR Article 99(2), Act 124/2025 section 47 | `test_start_dates.py::test_every_limit_says_when_it_starts_and_which_law_sets_it`, `test_start_dates.py::test_a_run_under_a_corrected_version_can_still_be_confirmed` |
| An incident keeps the version in force when the organisation became aware of it. None of these laws has a transition rule for incidents, so Corvin uses the event their own time limits run from | 2025/301 Article 5(1)(a), NIS2 Article 23(4), GDPR Article 33(1) | `test_start_dates.py::test_new_rules_apply_to_new_incidents_only`, `test_start_dates.py::test_new_limits_switch_themselves_on`, `test_start_dates.py::test_nothing_about_older_incidents_changes` |
| Finland's NIS2 rules: in force when it was detected | Act 124/2025 section 11(2) | `test_start_dates.py::test_finlands_nis2_rules_follow_the_detection_time`, `test_start_dates.py::test_finlands_nis2_criteria_follow_the_detection_time` |

**On the way**, as of 31 December 2026. None of it is law yet, so nothing in
Corvin follows it.

- **Digital Omnibus**, COM(2025) 837: only high-risk breaches would be
  reported under GDPR Article 33, within 96 hours instead of 72, and
  incidents would be reported in one place. The Council agreed its position
  on 21 October 2026, with a place to report in each country instead of one
  for the EU. No vote in Parliament was found. Both institutions' sites
  refuse automated access, so this comes from search results.
- **NIS2 changes**, COM(2026) 13: among other things, how ransomware is
  reported. Proposed on 20 January 2026.
- **A common form for GDPR breach notifications** from the European Data
  Protection Board: a first version came out in June 2026 for comments. No
  final one was found.

**Read, and nothing to change**, as of 31 December 2026:

- **Regulation (EU) 2026/2835** amends the GDPR from 18 January 2027. Fewer
  organisations have to keep records of their processing (Article 30(5)),
  and Article 4 gets two more definitions. What a breach is, Article 4(12),
  stays as it was.
- **Finland's Acts 785/2026 and 1115/2026** amend the Cybersecurity Act from
  1 January 2027: which authority supervises whom, and what the authority
  passes on.
- **Corrections to the EU acts.** Those to the DORA acts are for other
  languages than English. Those to NIS2 and GDPR in English concern articles
  not named here.

## Which regime applies

| Rule | Source | Tests |
|---|---|---|
| DORA covers financial entities, and they cannot opt out of it | DORA Article 2(1) | `test_applicability.py::test_non_financial_entity_follows_the_selected_regimes`, `test_applicability.py::test_settings_page_refuses_a_bank_without_dora` |
| DORA replaces NIS2 incident reporting for a financial entity, unless a reason is recorded | NIS2 Article 4(1), recital 28 | `test_applicability.py::test_dora_financial_entity_is_not_assessed_under_nis2`, `test_applicability.py::test_override_brings_nis2_back_with_the_recorded_reason` |
| GDPR stands on its own | GDPR Article 2(1) | `test_applicability.py::test_gdpr_is_independent_of_dora_and_nis2` |

## When an incident is reportable

| Rule | Source | Tests |
|---|---|---|
| `dora.critical_services`: critical services are affected; needed for every major incident | 2024/1772 Articles 6 and 8(1) | `test_dora_v2.py::test_two_thresholds_without_critical_services_is_not_major` |
| `dora.malicious_access`: a successful, malicious and unauthorised access is major on its own | 2024/1772 Articles 8(1) and 9(5)(b) | `test_dora_v2.py::test_malicious_unauthorised_access_alone_is_major` |
| Any such access counts: also into a system that supports nothing critical, through a supplier, or with no data loss known | 2024/1772 Articles 6(c) and 9(5)(b), as read in [ESA Q&A 2026_7779](https://www.eba.europa.eu/single-rule-book-qa/qna/view/publicId/2026_7779) | `test_dashboard_ui.py::test_a_break_in_counts_even_if_no_data_loss_is_known`, `test_phase0_baseline.py::test_m11_malicious_access_meets_the_critical_services_criterion`, `test_phase0_baseline.py::test_m11_the_question_covers_access_through_an_ict_provider` |
| A customer fooled by phishing in their own email is no DORA incident, unless the entity's services were affected | DORA Article 3(8), as read in [ESA Q&A 2025_7613](https://www.eba.europa.eu/single-rule-book-qa/qna/view/publicId/2025_7613) | `test_dashboard_ui.py::test_a_customer_fooled_by_phishing_is_not_a_break_in` |
| Otherwise two or more of the six thresholds below | 2024/1772 Article 8(1) | `test_dora_v2.py::test_one_threshold_is_not_enough`, `test_dora_v2.py::test_any_two_thresholds_with_critical_services_is_major` |
| `dora.clients_counterparts_transactions`: over 10% or 100,000 clients, 30% of counterparts, 10% of transactions, or a relevant one | 2024/1772 Article 9(1) | `test_dora_v2.py::test_thresholds_are_strict` |
| `dora.reputational_impact` | 2024/1772 Article 9(2) | `test_dora_v2.py::test_any_two_thresholds_with_critical_services_is_major` |
| `dora.duration_and_downtime`: over 24 hours, or over 2 hours down for critical functions | 2024/1772 Article 9(3) | `test_dora_v2.py::test_thresholds_are_strict`, `test_dora_v2.py::test_downtime_counts_only_for_critical_or_important_functions` |
| `dora.geographical_spread`: two or more Member States | 2024/1772 Article 9(4) | `test_dora_v2.py::test_thresholds_are_strict` |
| `dora.data_losses`: with an adverse impact | 2024/1772 Article 9(5)(a) | `test_dora_v2.py::test_data_losses_need_an_adverse_impact` |
| `dora.economic_impact`: over EUR 100,000 | 2024/1772 Article 9(6) | `test_dora_v2.py::test_thresholds_are_strict` |
| Staff time clearly spent on the incident is one of its costs, with or without paid overtime | 2024/1772 Article 7(1)(c), as read in [ESA Q&A 2025_7439](https://www.eba.europa.eu/single-rule-book-qa/qna/view/publicId/2025_7439) | `test_dashboard_ui.py::test_staff_time_counts_as_a_cost` |
| Two or more incidents that are not major on their own count as one major incident when they fall within six calendar months, share an apparent root cause and together meet the criteria | 2024/1772 Article 8(2) | `test_repeats.py::test_two_minor_incidents_with_one_cause_are_proposed_as_one_major`, `test_repeats.py::test_six_calendar_months_not_180_days`, `test_repeats.py::test_incidents_that_do_not_belong_together_are_left_alone`, `test_repeats.py::test_together_they_must_meet_the_criteria` |
| That is checked every month, except by microenterprises and entities under DORA Article 16(1) | 2024/1772 Article 8(2) | `test_repeats.py::test_it_runs_once_in_each_calendar_month`, `test_repeats.py::test_who_it_does_not_apply_to` |
| `nis2.severe_operational_or_financial`: severe disruption or financial loss | NIS2 Article 23(3)(a) | `test_rules_engine.py::test_either_nis2_condition_is_enough` |
| Providers of digital services have limits of their own. Corvin does not check them: the question says who has them, that meeting one means "yes", and that planned maintenance that goes to plan does not count | 2024/2690 Articles 3 and 5 to 14 | `test_dashboard_ui.py::test_digital_providers_are_told_of_their_own_nis2_limits` |
| `nis2.affects_other_persons`: considerable damage to others | NIS2 Article 23(3)(b) | `test_rules_engine.py::test_either_nis2_condition_is_enough` |
| `gdpr.breach_occurred`: a personal data breach, by accident too. Data that is out of reach for a while counts, unless that was planned maintenance | GDPR Articles 4(12) and 33(1), [EDPB Guidelines 9/2022](https://www.edpb.europa.eu/system/files/2023-04/edpb_guidelines_202209_personal_data_breach_notification_v2.0_en.pdf) paragraphs 17 to 22 | `test_rules_engine.py::test_gdpr_requires_both_breach_and_risk_all_combinator`, `test_dashboard_ui.py::test_the_gdpr_questions_ask_what_the_law_asks` |
| `gdpr.risk_to_individuals`: a risk to people is not unlikely. A high risk is one too, whatever was answered about a risk | GDPR Articles 33(1) and 34(1) | `test_rules_engine.py::test_gdpr_requires_both_breach_and_risk_all_combinator`, `test_rules_engine.py::test_a_high_risk_is_a_risk` |

## UK incident reporting

The rules start on 18 March 2027. Until then a UK firm can try them, and
Corvin says on the incident that they have not started. They set no figures:
the firm reports what it reasonably believes meets a threshold, so a person
answers each question.

| Rule | Source | Tests |
|---|---|---|
| The rules cover firms the FCA or the PRA authorises and payment service providers. A UK firm is under these and the GDPR, not under DORA and NIS2 | SUP 15.18.1R, Regulatory Reporting 25.1 | `test_uk_settings.py::test_a_uk_firm_is_assessed_under_uk_law_only`, `test_uk_settings.py::test_a_firm_no_uk_regulator_authorises_has_only_the_gdpr` |
| Banks, building societies, PRA-designated investment firms, Solvency II insurers, enhanced scope SMCR firms, CASS large firms, payment service providers, investment exchanges, trade repositories and credit rating agencies send the detailed report; the others a short one | SUP 15.18.3R | `test_uk_settings.py::test_who_sends_which_report_to_whom` |
| `uk_incident.operational_incident`: a service to someone outside the firm was disrupted, or their data was affected; needed for every report. A near miss is not one | SUP 15.18.6R(1), Regulatory Reporting 1.2, FG26/3 section 3.9 | `test_uk_rules.py::test_an_operational_incident_that_meets_one_threshold_is_reported`, `test_uk_rules.py::test_a_risk_without_an_operational_incident_is_not_reported` |
| `uk_incident.consumer_harm`: risk of intolerable harm to consumers, from which they cannot easily recover | SUP 15.18.6R(1)(a) | `test_uk_rules.py::test_an_operational_incident_that_meets_one_threshold_is_reported` |
| `uk_incident.safety_and_soundness`: risk to the firm's safety and soundness, or that of other market participants | SUP 15.18.6R(1)(b), Regulatory Reporting 25.2(1)(b) | `test_uk_rules.py::test_an_operational_incident_that_meets_one_threshold_is_reported` |
| `uk_incident.market`: risk to market stability, market integrity or confidence in the UK financial system | SUP 15.18.6R(1)(c) | `test_uk_rules.py::test_an_operational_incident_that_meets_one_threshold_is_reported` |
| `uk_incident.financial_stability`: risk to the stability of the UK financial system; asked only of an O-SII, a firm controlled by one, and an insurer above the PRA's size limits | Regulatory Reporting 25.2(1)(a) | `test_uk_rules.py::test_the_pras_own_thresholds_bind_the_firms_they_name`, `test_uk_rules.py::test_the_stability_question_covers_a_firm_under_an_o_sii` |
| `uk_incident.policyholder_protection`: risk to the protection of policyholders; asked only of insurers | Regulatory Reporting 25.2(1)(c) | `test_uk_rules.py::test_the_pras_own_thresholds_bind_the_firms_they_name` |
| `uk_initial`: as soon as practicable. Corvin shows 24 hours from the first decision that it is reportable, which is what the FCA and the PRA expect | SUP 15.18.6R and 15.18.7G, Regulatory Reporting 25.2, SS1/26 paragraph 4.5 | `test_uk_clock.py::test_the_first_report_is_expected_within_24_hours_of_the_decision`, `test_uk_deadlines.py::test_the_first_decision_that_it_is_reportable_counts` |
| `uk_initial` for a payment service provider: 4 hours from first detecting it, unless a person answered that payment services are not affected | SUP 15.14.18DD and 15.18.16G, FG26/3 section 7.6 | `test_uk_clock.py::test_payment_services_have_4_hours_from_detection`, `test_uk_deadlines.py::test_a_payment_service_provider_has_4_hours_unless_payments_are_not_affected` |
| Before a decision only those 4 hours are shown. The page tells other firms to decide, and after a day Corvin sends a reminder of its own | SUP 15.18.7G | `test_uk_deadlines.py::test_before_the_decision_only_a_payment_firm_sees_a_deadline`, `test_uk_deadlines.py::test_before_the_decision_another_firm_is_told_to_decide`, `test_uk_deadlines.py::test_a_day_without_a_decision_is_a_reminder` |
| `uk_intermediate`: as soon as practicable after a significant change, and once it is resolved. Corvin sees three of those changes for itself: it is resolved, it meets another threshold (or one that the PRA must be told of as well), or its origin is found after a report that left it empty or "Unknown" | SUP 15.18.8R, Regulatory Reporting 25.3, FG26/3 sections 7.9 to 7.12 and 7.16 | `test_uk_deadlines.py::test_an_update_is_owed_when_it_is_resolved_after_the_first_report`, `test_uk_deadlines.py::test_a_threshold_met_after_the_report_is_an_update`, `test_uk_deadlines.py::test_the_firms_own_soundness_found_at_risk_after_the_report_is_an_update`, `test_uk_deadlines.py::test_an_origin_found_after_the_report_is_an_update`, `test_uk_deadlines.py::test_no_update_is_owed_when_it_was_resolved_before_the_first_report` |
| `uk_final`: within 30 working days of the day it was resolved | SUP 15.18.9R(1), Regulatory Reporting 25.4 | `test_uk_clock.py::test_the_final_report_is_due_30_working_days_after_the_day_it_was_resolved`, `test_uk_clock.py::test_the_day_it_was_resolved_is_londons`, `test_uk_deadlines.py::test_the_final_deadline_appears_once_it_is_resolved` |
| Where that is impracticable, within 60. Corvin asks for the day and the reason, and a second person has to agree | SUP 15.18.9R(2), Regulatory Reporting 25.4, FG26/3 sections 7.13 and 7.14 | `test_uk_deadlines.py::test_a_later_final_report_needs_a_reason_a_date_and_a_second_person`, `test_uk_deadlines.py::test_the_later_date_lies_between_30_and_60_working_days` |
| The short report is sent once, with no update and no final report | SUP 15.18.4G and 15.18.6R(3) | `test_uk_clock.py::test_the_short_report_is_sent_once`, `test_uk_deadlines.py::test_a_short_report_firm_is_offered_one_report` |
| A detailed report is withdrawn by finalising it; for a short one the firm contacts its supervisor or the FCA's contact centre | PS26/2 chapter 2, on SUP 15.18 | `test_uk_deadlines.py::test_withdrawing_a_detailed_report_means_finalising_it`, `test_uk_deadlines.py::test_withdrawing_a_short_report_is_a_call_to_the_supervisor` |

A working day is the FCA's: not a Saturday, Sunday, Christmas Day, Good Friday
or a bank holiday in any part of the United Kingdom (FCA Handbook Glossary).
The PRA's rules do not define the term, so Corvin uses the FCA's for both. A
limit in days ends with its last day in London.

## Singapore incident reporting

MAS has a notice for each kind of firm it regulates. Corvin has those for
insurers (FSM-N03), banks (FSM-N05), payment systems and digital payment
tokens (FSM-N13) and capital markets firms (FSM-N21). They say the same in the
same paragraphs, so the rules below name only the paragraph. They set no
figures, so a person answers each question.

| Rule | Source | Tests |
|---|---|---|
| Which notice a firm is under, and which firms each one covers | Paragraph 1 of each notice. Left out: firms with another payment licence (FSM-N13 doesn't name them), and exchanges, clearing houses, trade repositories and benchmark firms (FSM-N21 paragraph 7 points to other regulations) | `test_sg_settings.py::test_a_firm_with_a_notice_is_under_mas_and_the_pdpa_only`, `test_sg_settings.py::test_a_firm_type_says_whom_its_notice_covers`, `test_sg_deadlines.py::test_each_kind_of_firm_reads_its_own_notice` |
| `mas_incident.malfunction_or_security_incident`: a critical system failed or there was a security breach; needed for every report | Notices, paragraph 2 | `test_sg_deadlines.py::test_an_incident_is_reportable_for_what_it_is_and_what_it_does` |
| `mas_incident.operations`: a severe and widespread impact on the firm's operations | Notices, paragraph 2 | `test_sg_deadlines.py::test_an_incident_is_reportable_for_what_it_is_and_what_it_does` |
| `mas_incident.customers`: it materially impacts the service to customers | Notices, paragraph 2 | `test_sg_deadlines.py::test_an_incident_is_reportable_for_what_it_is_and_what_it_does` |
| All three deadlines run from discovering the incident, which Corvin takes as detecting it. They show before the decision too, and no weekend or holiday moves one | Notices, paragraphs 7 and 8, MAS's FAQ answer 14 | `test_mas_clock.py::test_the_hour_the_day_and_the_fortnight_run_from_discovery`, `test_mas_clock.py::test_no_weekend_or_holiday_moves_one`, `test_sg_deadlines.py::test_the_deadlines_show_from_the_first_minute_as_provisional` |
| Where the firm only ascertained later that the incident meets the criteria, they run from then, once a second person agreed | Notices, paragraph 7, MAS's FAQ answer 12, and the owner's [decision](decisions.md) | `test_sg_deadlines.py::test_a_later_discovery_counts_once_a_second_person_agrees` |
| `mas_call`: by phone, as soon as possible and within 1 hour. It waits for no classification and no approval; a second person checks the record afterwards | Notices, paragraph 7 | `test_mas_call.py::test_it_is_recorded_before_any_decision_and_checked_afterwards` |
| Whom to call, and what to say | Circular MAS/TCRS/2025/08 paragraphs 5 and 6 | `test_mas_call.py::test_whom_to_call_follows_mas_office_hours`, `test_mas_call.py::test_the_sheet_fills_in_what_corvin_knows` |
| `mas_initial`: within 24 hours, for an incident discovered since 1 February 2026. This is MAS's guidance; the notice has no such limit, and the page says so | Circular MAS/TCRS/2025/08 paragraph 8 | `test_mas_clock.py::test_the_initial_report_has_a_limit_since_february_2026`, `test_mas_clock.py::test_each_deadline_names_its_source` |
| `mas_final`: within 14 days, or the later day that MAS allowed, once a second person agreed | Notices, paragraph 8 | `test_sg_deadlines.py::test_a_later_final_report_that_mas_allowed`, `test_mas_clock.py::test_a_later_day_that_mas_allowed` |

### Personal data breaches in Singapore

Corvin assesses a firm in Singapore under the Personal Data Protection Act
(PDPA), not under the GDPR. The act is read with the Notification of Data
Breaches Regulations 2021 ("the regulations" below) and with the Advisory
Guidelines on Key Concepts of the Personal Data Protection Commission (PDPC,
"the guidelines").

| Rule | Source | Tests |
|---|---|---|
| `pdpa.breach`: personal data was accessed, collected, used, disclosed, copied, changed or disposed of without permission, or was on a lost device. Breaches since 1 February 2021 | PDPA sections 26A and 26C(1) | `test_pdpa.py::test_a_breach_is_reportable_for_its_scale_or_its_harm`, `test_pdpa.py::test_the_duty_began_in_february_2021` |
| `pdpa.not_only_inside`: a breach that stayed inside the organisation is not notifiable, once a second person agreed. A lost device or data thrown away never counts as that | PDPA section 26B(4), the guidelines' paragraph 20.6 | `test_pdpa.py::test_that_it_stayed_inside_needs_a_second_person`, `test_pdpa.py::test_a_lost_laptop_is_never_only_inside` |
| `pdpa.scale`: 500 people or more are affected | PDPA section 26B(3), regulation 4 | `test_pdpa.py::test_a_breach_is_reportable_for_its_scale_or_its_harm` |
| `pdpa.listed_data`: data on the official list counts as significant harm, for one person too | PDPA section 26B(2), regulation 3 and the schedule | `test_pdpa.py::test_a_breach_is_reportable_for_its_scale_or_its_harm`, `test_pdpa.py::test_a_firm_in_singapore_is_asked_in_the_words_of_its_own_law` |
| `pdpa.other_harm`: significant harm to someone is likely for another reason | PDPA section 26B(1)(a) | `test_pdpa.py::test_a_breach_is_reportable_for_its_scale_or_its_harm` |
| No deadline runs before the decision. The page says to decide without delay, generally within 30 days, and that this is a guideline. Two reminders follow, after a day and a week before the thirty days end | PDPA section 26C(2), the guidelines' paragraph 20.4 | `test_pdpa.py::test_before_the_decision_the_page_gives_the_guideline_not_a_deadline`, `test_pdpa.py::test_two_reminders_to_decide`, `test_pdpa.py::test_thirty_days_are_counted_in_singapore` |
| `pdpa_commission`: as soon as practicable, by the end of the third calendar day after the day the breach was found notifiable. Weekends and holidays count | PDPA section 26D(1), the guidelines' footnote 78 | `test_pdpa.py::test_the_pdpc_is_told_by_the_end_of_the_third_day_after_the_decision`, `test_pdpa.py::test_it_runs_from_the_first_decision_that_it_is_reportable` |
| What the PDPC is told, in the form on its website | Regulation 5(1) and 5(4) | `test_pdpa.py::test_the_text_for_the_pdpc_has_everything_the_regulation_asks_for`, `test_pdpa.py::test_it_says_whether_the_people_are_told` |
| A late notification gives the reasons and the evidence for them | Regulation 5(2) | `test_pdpa.py::test_a_late_notification_gives_its_reasons_and_the_evidence`, `test_pdpa.py::test_a_text_made_in_time_cannot_be_approved_late_without_reasons` |
| `pdpa_individuals`: the people affected are told of a breach likely to do them significant harm, at the same time as the PDPC or after it. They are not told of one that is notifiable for its scale only | PDPA section 26D(2), regulation 6, the guidelines' paragraph 20.22 | `test_pdpa.py::test_people_are_told_of_significant_harm_not_of_numbers`, `test_pdpa.py::test_they_are_told_with_the_pdpc_or_after_it`, `test_pdpa.py::test_the_notice_to_them_has_what_the_regulation_asks_for`, `test_pdpa.py::test_nobody_is_told_of_a_breach_for_its_scale_only` |
| They need not be told when later steps or earlier protection made the harm unlikely, or when the PDPC agreed in writing. They must not be told when the police or the PDPC said so. Each needs a second person, and the PDPC is given the grounds | PDPA section 26D(5) to (7), regulation 5(3) | `test_pdpa.py::test_four_reasons_not_to_tell_them_each_with_a_second_person`, `test_pdpa.py::test_a_notice_that_is_forbidden_is_not_offered`, `test_pdpa.py::test_it_gives_the_grounds_for_not_telling_them` |
| Telling the PDPC does not replace telling MAS | PDPA section 26D(9) | `test_pdpa.py::test_telling_the_pdpc_leaves_mas_to_be_told` |

## When a report is due

| Report | Source | Tests |
|---|---|---|
| `dora_initial`: 4 hours from classification as major, no later than 24 hours from awareness | 2025/301 Article 5(1)(a) | `test_clocks.py::test_dora_normal_case_four_hours_from_classification`, `test_clocks.py::test_dora_24_hour_cap_kicks_in_when_classification_is_late`, `test_phase0_baseline.py::test_c1_not_reportable_first_then_major_runs_from_the_major_call` |
| For repeat incidents, awareness is when the last one was detected | 2025/302 Article 3 and Annex II, field 2.2 | `test_repeats.py::test_the_deadline_follows_the_last_incident`, `test_repeats.py::test_before_that_the_page_counts_from_the_check_not_from_weeks_ago` |
| `dora_initial`, classified more than 24 hours after awareness: 4 hours from classification | 2025/301 Article 5(2) | `test_clocks.py::test_dora_classified_more_than_24h_after_awareness_gets_four_hours` |
| `dora_intermediate`: 72 hours from the initial notification sent. That is the latest, and the page says so: sooner if the incident changes significantly or the authority asks | 2025/301 Article 5(1)(b), DORA Article 19(4)(b) | `test_clocks.py::test_dora_intermediate_and_final_run_from_previous_report_not_awareness`, `test_duties.py::test_the_page_says_when_72_hours_are_too_long` |
| `dora_final`: one month from the latest intermediate report sent | 2025/301 Article 5(1)(c) | `test_clocks.py::test_dora_final_report_uses_calendar_month_not_thirty_days` |
| "One month" ends on the same date in the entity's country, or on the month's last day | Regulation 1182/71 Article 3(2)(c) | `test_clocks.py::test_one_month_is_the_same_date_in_the_entitys_country`, `test_clocks.py::test_no_final_report_is_shown_as_due_after_its_legal_day` |
| A DORA deadline on a weekend or bank holiday moves to noon on the next working day | 2025/301 Article 5(4) | `test_weekend_rule.py::test_saturday_deadline_moves_to_noon_on_monday`, `test_weekend_rule.py::test_bank_holiday_is_skipped_as_well`, `test_weekend_rule.py::test_a_half_day_is_a_working_day` |
| Not for the initial and intermediate reports of banks, central counterparties, trading venues and NIS2 entities | 2025/301 Article 5(5) | `test_weekend_rule.py::test_who_is_excluded_under_article_5_5`, `test_weekend_rule.py::test_excluded_entities_keep_weekend_deadlines_for_initial_and_intermediate_only` |
| `nis2_early_warning`: 24 hours from awareness | NIS2 Article 23(4)(a) | `test_clocks.py::test_nis2_early_warning_and_notification_run_from_awareness` |
| `nis2_notification`: 72 hours from awareness | NIS2 Article 23(4)(b) | `test_clocks.py::test_nis2_early_warning_and_notification_run_from_awareness` |
| `nis2_notification` for a trust service provider: 24 hours, unless a person answered that its trust services are not affected. That answer moves the deadline later, so a second person checks it | NIS2 Article 23(4), last subparagraph; in Finland Act 124/2025 section 11(5), from detection | `test_nis2_trust_services.py::test_the_notification_is_due_within_24_hours`, `test_nis2_trust_services.py::test_a_provider_has_24_hours_unless_its_trust_services_are_not_affected`, `test_nis2_trust_services.py::test_answering_no_waits_for_a_second_person` |
| `nis2_final`: one month from the notification sent | NIS2 Article 23(4)(d) | `test_clocks.py::test_nis2_final_report_runs_from_the_submitted_incident_notification` |
| Finland: the 24 and 72 hours run from detection | Act 124/2025 section 11(2) | `test_nis2_jurisdiction.py::test_finland_runs_both_clocks_from_detection` |
| Finland: the final report, one month from the notification sent | Act 124/2025 section 13 | `test_nis2_jurisdiction.py::test_the_final_report_still_runs_from_the_notification_actually_submitted` |
| `gdpr_article_33`: 72 hours from awareness | GDPR Article 33(1) | `test_clocks.py::test_gdpr_72_hour_clock_and_high_risk_flag` |
| People at high risk are told without undue delay; no number of hours is shown | GDPR Article 34(1) | `test_phase0_baseline.py::test_keep_gdpr_notice_to_individuals_never_gets_a_72_hour_deadline` |

## What else must be sent

DORA and GDPR ask for these too, without giving a number of hours, so they
have no clock. All but the notice of a delay keep an incident from being
closed until they are done or a compliance user gives a reason; that one is
only offered.

| What | Source | Tests |
|---|---|---|
| `dora_clients`: clients are told, without undue delay, of a major incident that affects their financial interests, and of what was done about it | DORA Article 19(3) | `test_duties.py::test_clients_are_told_of_a_major_incident_that_affects_their_interests`, `test_duties.py::test_telling_the_clients_settles_it` |
| `dora_withdrawal`: the authority is told, with the reasons, when an incident reported as major at no time met the criteria | 2025/302 Article 5 | `test_duties.py::test_the_authority_is_told_when_a_reported_incident_never_was_major`, `test_duties.py::test_nothing_is_taken_back_that_was_never_reported` |
| The intermediate report is sent once regular activities are back, without waiting for its 72 hours, or updated if it was sent before that | DORA Article 19(4)(b), 2025/301 Article 5(1)(b) | `test_duties.py::test_the_first_intermediate_report_is_due_once_activities_are_back`, `test_duties.py::test_a_recovery_before_the_initial_notification_asks_for_nothing_more`, `test_duties.py::test_the_intermediate_report_is_updated_once_activities_are_back`, `test_duties.py::test_no_update_is_owed_after_the_final_report` |
| `dora_delay`: the authority is told of a late report, and why, before its time limit. The report stays due | 2025/301 Article 5(3) | `test_duties.py::test_a_delay_notice_names_the_report_and_its_time_limit`, `test_duties.py::test_the_report_stays_due_after_a_delay_notice` |
| `gdpr_individuals`: the people affected are told, without undue delay, of a breach likely to put them at high risk: what happened, in clear and plain language, the likely consequences, what was done, and who to ask | GDPR Article 34(1) and (2) | `test_gdpr_people.py::test_people_at_high_risk_are_told`, `test_gdpr_people.py::test_the_notice_asks_for_plain_words_and_holds_nothing_internal`, `test_gdpr_people.py::test_telling_the_people_settles_it_until_someone_disputes_it` |
| Not one by one when the data was unreadable to whoever got it, or later steps removed the high risk | GDPR Article 34(3)(a) and (b) | `test_gdpr_people.py::test_a_condition_counts_once_a_second_person_agrees`, `test_gdpr_people.py::test_a_condition_ends_with_the_decision_it_was_made_under` |
| Not one by one when that would take disproportionate effort: a public notice then tells them | GDPR Article 34(3)(c) | `test_gdpr_people.py::test_disproportionate_effort_still_needs_a_public_notice` |
| What the notification to the authority left out follows without undue further delay | GDPR Article 33(4) | `test_gdpr_people.py::test_what_is_not_known_yet_may_follow` |
| A notification after the 72 hours gives the reasons for the delay | GDPR Article 33(1) | `test_gdpr_people.py::test_a_late_notification_says_why`, `test_gdpr_people.py::test_a_text_written_in_time_is_not_approved_late_without_a_reason` |

## The review after the incident

It keeps an incident from being closed in the same way. Nobody but the
entity knows whether core activities were disrupted, so Corvin asks and does
not check the answer.

| What | Source | Tests |
|---|---|---|
| A major incident that disrupted core activities is reviewed: how alerts, forensics, escalation and communication went, and what has to improve. Corvin asks once regular activities are back or the final report is sent | DORA Article 13(2) | `test_post_incident_review.py::test_the_review_is_asked_for_once_the_incident_is_over`, `test_post_incident_review.py::test_what_the_article_asks_for_cannot_be_left_out`, `test_post_incident_review.py::test_an_incident_is_not_closed_before_its_review` |
| Not when core activities were not disrupted, nor for an entity under the simplified framework, to which Article 13 does not apply | DORA Articles 13(2) and 16(1) | `test_post_incident_review.py::test_no_review_is_owed_when_core_activities_were_not_disrupted` |
| A UK firm that sends the detailed report says in the final one when the review was done, what it found and what is done about it | SUP 15.18.9R and Annex 15.1R | `test_post_incident_review.py::test_a_uk_firm_reviews_it_once_it_is_resolved` |

## What goes in a DORA report

The three DORA reports are the numbered fields of the official form, in its
order and with its names. Where the European supervisors' instructions of
16 September 2026 ("DORA Incident Reporting: Operational Instructions") read
Annex II differently, Corvin follows them, in two places: field 3.17 is
always filled in, and field 3.25 says "excluding identity theft".

| Rule | Source | Tests |
|---|---|---|
| The form has 76 fields, with these names, in this order | 2025/302 Article 1(1) and Annex I | `test_dora_form.py::test_the_form_has_every_field_of_annex_i_in_order`, `test_dora_form.py::test_the_lists_to_choose_from_are_as_long_as_in_annex_ii` |
| The initial notification holds sections 1 and 2, the intermediate report section 3 too, the final report all four | 2025/302 Article 1(1) and Annex I | `test_dora_form.py::test_each_report_has_its_own_sections` |
| Which fields are always needed, and which only in some cases | 2025/302 Annex I, last three columns, and Annex II, section 1 to section 4 | `test_dora_form.py::test_the_reports_ask_only_for_what_applies`, `test_dora_form.py::test_an_answer_can_ask_for_more`, `test_dora_form.py::test_the_facts_decide_which_fields_apply` |
| How times, durations, percentages and amounts are written | 2025/302 Annex II, section 1 to section 4 | `test_dora_form.py::test_values_are_written_as_annex_ii_asks` |
| Taking back "major" uses the same form: field 1.1 gives the type, field 2.10 the reasons | 2025/302 Article 5 and Annex II, field 2.10 | `test_dora_form.py::test_a_withdrawal_gives_the_type_the_incident_and_the_reasons` |
| A correction goes in the latest report sent, with everything it says. Corvin points to that one and keeps it on the record when someone goes on with an older one. It refuses nothing, because this is guidance, and a report the authority rejected is corrected itself | Operational Instructions, point 5, on 2025/302 Article 1(2) and (4) | `test_dora_corrections.py::test_the_latest_report_is_the_one_to_correct`, `test_dora_corrections.py::test_a_report_the_authority_rejected_is_corrected_itself`, `test_dora_corrections.py::test_going_on_with_an_older_report_is_on_the_record` |
| The entity's LEI code and the incident's reference stay the same from the first report to the final one. The reference never changes in Corvin; a new LEI code in Settings is pointed out | Operational Instructions, point 6, on fields 1.3 and 2.1 of 2025/302 Article 1(1) and Annex I | `test_dora_corrections.py::test_a_new_lei_is_pointed_out_before_the_next_report` |

## What goes in a report to the FCA and the PRA

The regulators publish the names, the explanations and the lists to choose
from in their Reporting Fields Document. Corvin has the version of December
2026 and, for how to fill it in, FCA FG26/3, chapters 6 and 7.

| Rule | Source | Tests |
|---|---|---|
| The detailed report has 43 fields, and each phase has its own mandatory ones. What was sent in an earlier phase stays in the later reports | SUP 15 Annex 15.1R and note 1, Regulatory Reporting 25 | `test_uk_form.py::test_the_detailed_report_has_every_row_of_the_annex`, `test_uk_form.py::test_the_detailed_report_asks_more_as_it_goes`, `test_uk_form.py::test_the_lists_to_choose_from_are_as_long_as_the_regulators` |
| Once the incident is resolved, more of it is mandatory | SUP 15 Annex 15.1R, notes 2 and 3 | `test_uk_form.py::test_what_each_note_of_the_annex_means`, `test_uk_form.py::test_an_incident_that_is_over_has_more_to_say_in_its_first_report` |
| The impact tolerance only for an important business service, the supplier only when the origin is a third party | SUP 15 Annex 15.1R, notes 5 and 7 | `test_uk_form.py::test_the_tolerance_is_for_an_important_business_service`, `test_uk_form.py::test_an_answer_can_ask_for_more` |
| A payment service provider gives the customers and transactions affected from the update on. The annex has them as not applicable in the first report; one sentence of FG26/3 asks for them there too once the incident is resolved, so they can be answered early | SUP 15 Annex 15.1R, rows 26 to 30 and note 6 | `test_uk_form.py::test_a_payment_firm_gives_its_figures_in_the_update` |
| The short report has 16 fields | SUP 15 Annex 15.2R | `test_uk_form.py::test_the_short_report_has_every_row_of_its_annex`, `test_uk_form.py::test_a_firm_that_reports_in_short_has_the_short_form` |
| The report says which thresholds were met, and by that whom it is for. Safety and soundness is a threshold of both, but the FCA's covers others in the market and the PRA's the firm alone. Where that is the one reason to tell the PRA, Corvin asks whether the firm itself is at risk; until someone answers, both are named. A regulator that has a report gets the later ones too | SUP 15 Annex 15.1R, rows 1 and 3, SUP 15.18.6R(1)(b), 15.18.8R and 15.18.9R, Regulatory Reporting 25.2(1)(b), 25.3 and 25.4, FG26/3 section 7.16 | `test_uk_form.py::test_the_triggers_say_who_is_told`, `test_uk_form.py::test_whose_soundness_is_asked_only_when_it_decides_who_is_told`, `test_uk_rules.py::test_whose_soundness_is_at_risk_is_asked_once_one_is`, `test_uk_deadlines.py::test_a_regulator_that_has_a_report_gets_the_later_ones_too` |
| Taking a detailed report back is a final report. The rules do not say which of its fields that needs, so Corvin asks for none beyond the first report's and says so | SUP 15.18.9R, PS26/2 chapter 2 | `test_uk_form.py::test_a_withdrawal_is_the_final_report_and_says_so` |

## What goes in a report to MAS

Corvin has the fields of MAS's Incident Reporting Template, version 1.1 of
9 April 2026. Someone copies them into MAS's own file and sends that through
MAS-Tx.

| Rule | Source | Tests |
|---|---|---|
| The form has these fields, tables and lists, with these names, in this order | Circular MAS/TCRS/2025/08 paragraph 7, and the template | `test_mas_form.py::test_the_form_has_every_field_of_the_template_in_its_order`, `test_mas_form.py::test_the_tables_have_the_templates_columns_and_rows`, `test_mas_form.py::test_the_lists_to_choose_from_are_as_long_as_mas_has_them` |
| The initial report needs part A, and takes what is known of part B. The final one needs both | Circular MAS/TCRS/2025/08 paragraph 7, and the template | `test_mas_form.py::test_the_initial_report_asks_for_part_a`, `test_mas_form.py::test_what_is_known_of_part_b_goes_into_the_initial_report_too`, `test_mas_form.py::test_the_final_report_asks_for_both_parts` |
| MAS was notified when it was phoned, and the time of discovery is the one the deadlines run from | Notices, paragraph 7, and the template's A2.3 | `test_mas_form.py::test_the_notification_is_the_recorded_phone_call`, `test_mas_form.py::test_the_time_of_discovery_is_the_one_the_deadlines_run_from` |
| The initial report is asked for since 1 February 2026 | Circular MAS/TCRS/2025/08 paragraph 8 | `test_mas_form.py::test_before_february_2026_mas_expected_no_initial_report` |
| Part C, the technical traces of a cyber attack, stays on MAS's own file | Circular MAS/TCRS/2025/08 paragraph 7, and the template | `test_mas_form.py::test_the_page_leaves_part_c_to_mas_own_file` |

## Records to keep

| Rule | Source | Tests |
|---|---|---|
| Every personal data breach is documented, reported or not, with its facts, its effects and the remedial action | GDPR Article 33(5) | `test_breach_register.py::test_it_lists_every_breach_reported_or_not`, `test_breach_register.py::test_a_breach_without_its_effects_or_remedy_is_marked`, `test_breach_register.py::test_the_export_holds_what_the_article_asks_for_and_is_on_the_record` |
| In Singapore, with every step of how it was assessed: the answers, each decision, when and by whom | The guidelines, paragraph 20.5 | `test_pdpa.py::test_the_register_keeps_how_each_breach_was_assessed`, `test_pdpa.py::test_the_register_says_why_no_report_was_needed` |

## Erasing personal data

| Rule | Source | Tests |
|---|---|---|
| An erasure names its basis: retention ended, request upheld, or entered by mistake | GDPR Articles 5(1)(e), 17(1) and 5(1)(c) | `test_erasure.py::test_each_basis_names_its_article` |
| In Singapore: retention ended, or entered by mistake. The PDPA gives nobody a right to have data erased | PDPA section 25 | `test_pdpa.py::test_erasing_names_the_pdpa` |

What is not covered yet: [limitations.md](limitations.md) and
[roadmap.md](roadmap.md).
