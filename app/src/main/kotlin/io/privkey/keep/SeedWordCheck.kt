package io.privkey.keep

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.privkey.keep.ui.theme.Dimens
import java.security.SecureRandom

private const val QUESTIONS = 3
private const val CHOICES = 4

/** Asks for the word at [position], counted from 0. */
internal class SeedWordQuestion(val position: Int, val answer: String, val choices: List<String>) {
    // By value, since a phrase can hold the same word twice.
    fun accepts(choice: String?) = choice == answer
}

/**
 * Questions about [words] at random positions. The wrong choices are other words of the phrase,
 * so words written down in the wrong order are noticed too. A phrase that repeats itself has too
 * few of those and is filled up from the word list.
 */
internal fun seedWordQuestions(words: List<String>): List<SeedWordQuestion> {
    val random = SecureRandom()
    return words.indices.shuffled(random).take(QUESTIONS).sorted().map { position ->
        val answer = words[position]
        val others = (words.shuffled(random) + BIP39_WORD_LIST.shuffled(random)).distinct() - answer
        SeedWordQuestion(position, answer, (others.take(CHOICES - 1) + answer).shuffled(random))
    }
}

@Composable
internal fun SeedWordQuestionRow(
    question: SeedWordQuestion,
    chosen: String?,
    enabled: Boolean,
    onChoose: (String) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(Dimens.space8)) {
        val label = stringResource(R.string.create_account_check_word, question.position + 1)
        Text(label, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        Column(Modifier.selectableGroup().semantics { contentDescription = label }, verticalArrangement = Arrangement.spacedBy(Dimens.space8)) {
            question.choices.chunked(2).forEach { pair ->
                Row(horizontalArrangement = Arrangement.spacedBy(Dimens.space8)) {
                    pair.forEach { word ->
                        Choice(word, chosen == word, enabled, Modifier.weight(1f)) { onChoose(word) }
                    }
                }
            }
        }
    }
}

@Composable
private fun Choice(word: String, selected: Boolean, enabled: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = modifier
            .clip(MaterialTheme.shapes.medium)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick),
        shape = MaterialTheme.shapes.medium,
        color = if (selected) colors.primaryContainer else colors.surface,
        contentColor = if (selected) colors.onPrimaryContainer else colors.onSurface,
        border = BorderStroke(Dimens.cardBorderWidth, if (selected) colors.primary else colors.outline)
    ) {
        Box(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(Dimens.space8), contentAlignment = Alignment.Center) {
            Text(word, style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
        }
    }
}
