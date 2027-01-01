package io.privkey.keep

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.ui.components.KeepStepPage
import io.privkey.keep.ui.components.SignPolicyOptionRow
import io.privkey.keep.ui.components.ThreeKeys
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class OnboardingStep { WELCOME, HOW_IT_WORKS, POLICY }

// Auto does the same as Basic for now, so it is left to the settings.
private val OFFERED_POLICIES = listOf(SignPolicy.BASIC, SignPolicy.MANUAL)

/**
 * [onDone] gets the policy the user confirmed, or null when one is already saved. That one
 * stays as it is, because nothing was asked about it here.
 */
@Composable
fun OnboardingScreen(
    readPolicy: () -> StorageRead,
    onDone: (SignPolicy?) -> Unit
) {
    val scope = rememberCoroutineScope()
    var step by rememberSaveable { mutableStateOf(OnboardingStep.WELCOME) }
    // Null until the page was first opened. A choice made there outlasts going back.
    var selectedPolicy by rememberSaveable { mutableStateOf<SignPolicy?>(null) }

    BackHandler(enabled = step != OnboardingStep.WELCOME) { step = OnboardingStep.WELCOME }

    when (step) {
        OnboardingStep.WELCOME -> WelcomeStep(
            onStart = {
                scope.launch {
                    val stored = withContext(Dispatchers.IO) { readPolicy() }
                    val offered = when (stored) {
                        is StorageRead.Found -> return@launch onDone(null)
                        StorageRead.Absent -> SignPolicy.BASIC
                        // It could be stricter than Basic, so the strictest is offered.
                        StorageRead.Unavailable -> SignPolicy.MANUAL
                    }
                    if (selectedPolicy == null) selectedPolicy = offered
                    step = OnboardingStep.POLICY
                }
            },
            onHowItWorks = { step = OnboardingStep.HOW_IT_WORKS }
        )
        OnboardingStep.HOW_IT_WORKS -> HowItWorksStep(onBack = { step = OnboardingStep.WELCOME })
        OnboardingStep.POLICY -> PolicyStep(
            selected = selectedPolicy ?: SignPolicy.MANUAL,
            onSelect = { selectedPolicy = it },
            onContinue = { onDone(selectedPolicy ?: SignPolicy.MANUAL) },
            onBack = { step = OnboardingStep.WELCOME }
        )
    }
}

@Composable
private fun WelcomeStep(onStart: () -> Unit, onHowItWorks: () -> Unit) {
    KeepStepPage(
        title = stringResource(R.string.onboarding_title),
        onBack = null,
        actions = {
            Button(onClick = onStart, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.onboarding_get_started))
            }
            TextButton(onClick = onHowItWorks) {
                Text(stringResource(R.string.onboarding_how_it_works))
            }
        }
    ) {
        Text(
            stringResource(R.string.onboarding_headline),
            style = MaterialTheme.typography.headlineLarge,
            modifier = Modifier.semantics { heading() }
        )
        Text(
            stringResource(R.string.onboarding_intro),
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        ThreeKeys()
    }
}

@Composable
private fun HowItWorksStep(onBack: () -> Unit) {
    KeepStepPage(
        title = stringResource(R.string.onboarding_how_it_works),
        onBack = onBack,
        actions = {
            Button(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.onboarding_understood))
            }
        }
    ) {
        Topic(R.string.onboarding_frost_title, R.string.onboarding_frost_body)
        HorizontalDivider()
        Topic(R.string.onboarding_threshold_title, R.string.onboarding_threshold_body)
        HorizontalDivider()
        Topic(R.string.onboarding_nsec_title, R.string.onboarding_nsec_body)
        HorizontalDivider()
        Topic(R.string.onboarding_backup_title, R.string.onboarding_backup_body)
    }
}

@Composable
private fun Topic(title: Int, body: Int) {
    Column(Modifier.padding(vertical = Dimens.space4), verticalArrangement = Arrangement.spacedBy(Dimens.space8)) {
        Text(
            stringResource(title),
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() }
        )
        Text(
            stringResource(body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun PolicyStep(
    selected: SignPolicy,
    onSelect: (SignPolicy) -> Unit,
    onContinue: () -> Unit,
    onBack: () -> Unit
) {
    KeepStepPage(
        title = stringResource(R.string.onboarding_sign_policy_heading),
        onBack = onBack,
        actions = {
            Button(onClick = onContinue, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.onboarding_continue))
            }
        }
    ) {
        Text(
            stringResource(R.string.onboarding_sign_policy_subheading),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(Dimens.space12)) {
            OFFERED_POLICIES.forEach { policy ->
                SignPolicyOptionRow(
                    policy = policy,
                    isSelected = selected == policy,
                    onSelected = { onSelect(policy) }
                )
            }
        }
    }
}
